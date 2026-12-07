"""The decision, and the client that makes it."""

from __future__ import annotations

import hmac
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Pattern, Sequence
from urllib.parse import parse_qs, urlsplit

from . import tokens as _tokens
from .api import call_verify_bot
from .browser import is_navigation, looks_like_browser
from .cache import MemoryStore, Store, cache_key
from .hosting import detect_host
from .ip import UNKNOWN, get_ip, normalize_ip, valid_ip
from .pages import Response, block_page, verification_page

logger = logging.getLogger("blockbots")

DEFAULT_API_URL = "https://api.blockbots.org/v1/verify-bot"
DEFAULT_SDK_URL = (
    "https://cdn.jsdelivr.net/gh/blockbots-org/blockbots-js@latest"
    "/blockbots.esm.js?v1.4"
)

#: How long a rejected API key switches protection off for.
SERVICE_DISABLED_SECONDS = 300

#: Cache subject for "the API is serving this key". Not an IP, but it shares the
#: keyspace, so it is spelled like one and keyed per site rather than per visitor.
#: The same subject name is used by the PHP and Node clients.
KEY_STATE = "__keyok"

ExcludeRule = "str | Pattern[str] | Callable[[Request], bool]"


@dataclass(frozen=True)
class Request:
    """Everything the client needs out of a request, normalised.

    Framework adapters build this; nothing below here knows about WSGI, ASGI or
    Django. Header names are lower case, as both WSGI and ASGI ultimately deliver
    them.
    """

    method: str = "GET"
    #: Path and query, e.g. ``/pricing?x=1``.
    path: str = "/"
    headers: Mapping[str, str] = field(default_factory=dict)
    remote_addr: str = ""
    secure: bool = False
    #: The framework's own request object, handed to ``client_ip`` and ``exclude``
    #: callables so they can read whatever they need.
    raw: Any = None

    @property
    def user_agent(self) -> str:
        return (self.headers.get("user-agent") or "").strip()

    @property
    def host(self) -> str:
        return self.headers.get("host") or ""

    @property
    def path_only(self) -> str:
        return self.path.split("?", 1)[0]

    @property
    def query(self) -> str:
        _, _, query = self.path.partition("?")
        return query


@dataclass(frozen=True)
class Decision:
    """What should happen to this request."""

    action: str  # "allow" | "block" | "challenge"
    allow: bool
    reason: str
    ip: str
    user_agent: str = ""
    #: Automatic HTTP response, when the middleware should intercept.
    response: Response | None = None
    verdict: str = "unknown"


class Blockbots:
    """Server-side Blockbots client.

    ``check()`` reads a request and returns a :class:`Decision` without touching the
    response. The WSGI, ASGI and Django adapters act on it.
    """

    def __init__(
        self,
        api_key: str | None = None,
        *,
        api_url: str | None = None,
        sdk_url: str = DEFAULT_SDK_URL,
        enabled: bool = True,
        mode: str = "block_page",
        debug: bool = False,
        retries: int = 1,
        delay: int = 1000,
        timeout: float = 1.5,
        cache_ttl: int = 3600,
        cache_max: int = 10_000,
        key_check_ttl: int | None = None,
        challenge_status: int = 200,
        cookie_name: str = _tokens.COOKIE_NAME,
        trusted_proxies: str | Sequence[str] | None = None,
        client_ip: Any = None,
        exclude: Sequence[Any] = (),
        selftest: str = "",
        store: Store | None = None,
    ) -> None:
        self.api_key = api_key or os.environ.get("BLOCKBOTS_API_KEY", "")
        if not self.api_key:
            raise ValueError(
                "Blockbots: api_key is required "
                "(pass it to Blockbots() or set BLOCKBOTS_API_KEY)"
            )

        self.api_url = api_url or os.environ.get("BLOCKBOTS_API_URL") or DEFAULT_API_URL
        self.sdk_url = sdk_url
        if mode not in ("block_page", "silent", "api"):
            raise ValueError("choose block_page or api for mode")
        self.mode = mode
        self.enabled = enabled
        self.debug = debug
        self.retries = retries
        self.delay = delay
        self.timeout = timeout
        self.cache_ttl = cache_ttl
        self.key_check_ttl = key_check_ttl
        self.challenge_status = challenge_status
        self.cookie_name = cookie_name
        self.trusted_proxies = (
            trusted_proxies
            if trusted_proxies is not None
            else os.environ.get("BLOCKBOTS_TRUSTED_PROXIES")
        )
        self.client_ip = client_ip
        self.exclude = tuple(exclude)
        self.selftest_secret = selftest or os.environ.get("BLOCKBOTS_SELFTEST", "")

        self.store: Store = store if store is not None else MemoryStore(cache_max)
        self.store_name = "custom" if store is not None else "memory"

        # Hard requirement, not a degraded mode: every decision here is anchored in
        # the Ed25519 signature of the session token. Without it that signature
        # cannot be checked, so the library stands aside and leaves the site alone.
        self.crypto_available = _tokens.CRYPTO_AVAILABLE
        if not self.crypto_available:
            logger.error(
                "Blockbots: the 'cryptography' package is required to verify session "
                "tokens and is not installed - protection disabled. "
                "Install it with: pip install cryptography"
            )

        # "The API refused this key" is per site, not per visitor, and a timestamp
        # expresses that better than a cache entry. Only crawler requests ever reach
        # the API: an ordinary visitor goes straight to the verification page, whose
        # script then calls /v1/js with the same dead key, fails, and shows the
        # blocked loader. Without this flag a lapsed subscription takes the site down
        # for everyone -- the one outcome no bot protection should ever produce.
        self.service_disabled_until = 0.0

    # ── Request helpers ─────────────────────────────────────────────────────────

    @property
    def host_platform(self):
        """The detected serverless host, or ``None`` on an ordinary server."""
        return detect_host()

    def origin_for(self, request: Request) -> str:
        forwarded = request.headers.get("x-forwarded-proto")
        scheme = (
            forwarded.split(",")[0].strip()
            if forwarded
            else ("https" if request.secure else "http")
        )
        return f"{scheme}://{request.host or 'localhost'}"

    def resolve_ip(self, request: Request) -> tuple[str, str]:
        """``(ip, source)``.

        The socket is preferred wherever there is one, because it is the only value a
        visitor cannot forge. A header is used only when the application named it or
        when the platform that overwrites it has been positively identified -- never
        merely because a socket was missing.
        """
        if self.client_ip:
            if callable(self.client_ip):
                try:
                    raw = self.client_ip(request.raw if request.raw is not None else request)
                except Exception:
                    logger.exception("Blockbots: the client_ip callable raised")
                    raw = None
            else:
                raw = request.headers.get(str(self.client_ip).lower())
            candidate = normalize_ip(raw if isinstance(raw, str) else None)
            if valid_ip(candidate):
                return candidate, "client_ip option"

        from_socket = get_ip(request.remote_addr, request.headers, self.trusted_proxies)
        if from_socket != UNKNOWN:
            return from_socket, "socket"

        host = self.host_platform
        if host is not None:
            for header in (host.header, host.fallback):
                if not header:
                    continue
                chain = request.headers.get(header) or ""
                # Right to left, as everywhere else.
                for part in reversed(chain.split(",")):
                    candidate = normalize_ip(part)
                    if valid_ip(candidate):
                        return candidate, f"{host.name} ({header})"

        return UNKNOWN, "unresolved"

    def get_request_ip(self, request: Request) -> str:
        return self.resolve_ip(request)[0]

    def is_excluded(self, request: Request) -> bool:
        """Paths the middleware leaves alone.

        The PHP client has no such switch, and that is a known gap there: an admin
        area, an API route and a payment webhook all go through verification with one
        site-wide on/off as the only lever.
        """
        path = request.path_only
        for rule in self.exclude:
            if callable(rule) and not isinstance(rule, (str, bytes)):
                try:
                    if rule(request.raw if request.raw is not None else request):
                        return True
                except Exception:
                    logger.exception("Blockbots: an exclude callable raised")
                continue
            if isinstance(rule, re.Pattern):
                if rule.search(path):
                    return True
                continue
            if isinstance(rule, str) and rule:
                prefix = rule if rule.endswith("/") else rule + "/"
                if path == rule or path.startswith(prefix):
                    return True
        return False

    def is_selftest_request(self, request: Request) -> bool:
        secret = self.selftest_secret
        if not secret:
            return False

        supplied = parse_qs(request.query).get("bb-selftest")
        if not supplied:
            return False

        return hmac.compare_digest(str(secret), supplied[0])

    # ── Verdict cache ───────────────────────────────────────────────────────────

    def cache_get(self, ip: str, user_agent: str) -> str | None:
        # An undetermined IP would make every such request share one entry.
        if ip == UNKNOWN:
            return None
        try:
            return self.store.get(cache_key(ip, user_agent))
        except Exception:
            logger.warning("Blockbots: cache read failed", exc_info=True)
            return None

    def cache_set(self, ip: str, user_agent: str, status: str) -> None:
        if ip == UNKNOWN:
            return
        try:
            self.store.set(cache_key(ip, user_agent), status, self.cache_ttl)
        except Exception:
            logger.warning("Blockbots: cache write failed", exc_info=True)

    # ── Is the key usable at all? ───────────────────────────────────────────────

    def _before_challenge(self, request: Request, ip: str, ua: str) -> Decision | None:
        """Resolve this visitor's policy. Only confirmed legacy keys can serve a challenge."""
        key = cache_key(KEY_STATE, None, per_agent=False)
        try:
            if self.store.get(key) == "ok":
                return None
        except Exception:
            logger.warning("Blockbots: cache read failed", exc_info=True)

        result = self._verify(request, ip, ua)
        error = result.get("error")
        if error:
            if error == "unauthorized":
                self.note_unauthorized(result.get("http_status"))
            return Decision("allow", True, error, ip, ua)

        verdict = result.get("verdict", "unknown")
        if result.get("action") == "allow":
            return Decision("allow", True, "campaign_policy", ip, ua, verdict=verdict)
        if result.get("action") == "block" and verdict == "bot":
            return self._block(verdict, ip, ua)
        if "action" in result or not isinstance(result.get("verified"), bool):
            return Decision("allow", True, "invalid_response", ip, ua)

        try:
            self.store.set(key, "ok", self.key_check_ttl)
        except Exception:
            logger.warning("Blockbots: cache write failed", exc_info=True)
        return None

    def note_unauthorized(self, http_status=None) -> None:
        """Shared by both callers: remember the rejection and say so once."""
        self.service_disabled_until = time.time() + SERVICE_DISABLED_SECONDS
        logger.error(
            "Blockbots: API rejected the key with HTTP %s - the key is unknown, the "
            "subscription has lapsed, or the Origin does not match the registered "
            "domain. Protection is off for %d seconds.",
            http_status or "4xx",
            SERVICE_DISABLED_SECONDS,
        )

    # ── The decision ────────────────────────────────────────────────────────────

    def _verify(self, request: Request, ip: str, user_agent: str) -> dict:
        return call_verify_bot(
            url=self.api_url,
            api_key=self.api_key,
            ip=ip,
            user_agent=user_agent,
            origin=self.origin_for(request),
            timeout=self.timeout,
        )

    def check(self, request: Request) -> Decision:
        """What should happen to this request?

        Reads the request and may call the API, but writes nothing to the response.
        """
        ua = request.user_agent
        ip, _source = self.resolve_ip(request)

        def allow(reason: str, verdict: str = "unknown") -> Decision:
            return Decision("allow", True, reason, ip, ua, verdict=verdict)

        if not self.enabled:
            return allow("disabled")
        if not self.crypto_available:
            return allow("crypto_unavailable")
        if self.is_excluded(request):
            return allow("excluded")

        # The API refused this key recently -- stand aside entirely rather than show a
        # verification page the visitor can never pass.
        if self.service_disabled_until > time.time():
            return allow("service_disabled")

        token = _tokens.read_cookie(request.headers.get("cookie"), self.cookie_name)
        if token:
            result = _tokens.validate_token(
                token, host=request.host, ip=ip, debug=self.debug
            )
            if result.ok and result.payload:
                if result.payload.get("action") == "block":
                    return self._block("token_valid", ip, ua)
                return allow("token_valid", result.payload.get("verdict", "human"))

        if self.mode == "api" and (not ua or looks_like_browser(ua)):
            return allow("no_campaign_verdict")

        if self.mode != "block_page":
            if ip == UNKNOWN:
                return allow("ip_unresolved")
            result = self._verify(request, ip, ua)
            error = result.get("error")
            if error == "unauthorized":
                self.note_unauthorized(result.get("http_status"))
            if error:
                return allow(error)
            verdict = result.get("verdict", "unknown")
            if result.get("action") == "allow":
                return allow("campaign_policy", verdict)
            if result.get("action") == "block" and verdict == "bot":
                return self._block("bot", ip, ua)
            # Legacy crawler responses carry a reason instead of a policy action.
            if (not result.get("action") and ua and not looks_like_browser(ua)
                    and result.get("verified") is False
                    and result.get("reason") in ("blocked", "spoofed_crawler")):
                return self._block(result["reason"], ip, ua)
            return allow("no_campaign_verdict")

        # Anything that is not recognisably a browser is a candidate for verification.
        # That covers self-identified crawlers and, just as importantly, tooling nobody
        # has catalogued yet -- no pattern list to keep in sync.
        #
        # An empty User-Agent is skipped: there is nothing for the API to judge, so it
        # answers "missing useragent", which is not a verdict but would read as one.
        if ua and not looks_like_browser(ua):
            cached = self.cache_get(ip, ua)
            if cached == "allowed":
                return allow("cached_allowed")
            if cached == "disallowed":
                return self._block("cached_disallowed", ip, ua)

            result = self._verify(request, ip, ua)

            if result.get("action") == "allow":
                return allow(result["verdict"], result["verdict"])
            if result.get("action") == "block":
                return self._block(result["verdict"], ip, ua)

            if result.get("error") == "unauthorized":
                # Short window so that renewing a subscription takes effect on its own.
                self.note_unauthorized(result.get("http_status"))
                return allow("unauthorized")

            # Fail open -- API unreachable or an unexpected response.
            error = result.get("error")
            if error:
                return allow(f"api_{error}")

            if result.get("status") and result.get("verified"):
                self.cache_set(ip, ua, "allowed")
                return allow("verified_bot")

            # "not_bot" means the API did not recognise a crawler at all -- a miss by
            # the browser heuristic above, not a verdict. Blocking on it would 403
            # real people. Anything else is a crawler that failed its check.
            reason = result.get("reason") or ""
            if result.get("verified") is False and reason != "not_bot":
                self.cache_set(ip, ua, "disallowed")
                return self._block(reason or "unverified_bot", ip, ua)

        # The verification page only makes sense for a navigation the browser can
        # reload. On POST/PUT/... it would swallow the request body -- the handler
        # never runs and the reload() in the page repeats the navigation, losing or
        # double-sending the data. On fetch/XHR it would arrive where the caller
        # expects JSON. Detected bots are already stopped above.
        if request.method not in ("GET", "HEAD"):
            return allow("not_a_navigation")
        if not is_navigation(request.headers):
            return allow("not_a_navigation")

        # Never serve a challenge nobody can pass.
        #
        # The API binds every token to the address it saw, and this client refuses a
        # token whose ip claim does not match. With no address resolved, that
        # comparison can never succeed: the visitor passes verification, gets a token,
        # comes back, is refused, and is sent to the same page again -- forever. A site
        # stuck in that loop is down, which is strictly worse than one merely
        # unprotected.
        if ip == UNKNOWN:
            logger.error(
                "Blockbots: could not determine the client address, so verification "
                "would loop forever - protection is off for this request. Set the "
                "client_ip option to the header your platform sets."
            )
            return allow("ip_unresolved")

        # Explicit opt-in for integrations that previously checked the key here.
        if self.key_check_ttl is not None and (not ua or looks_like_browser(ua)):
            decision = self._before_challenge(request, ip, ua)
            if decision is not None:
                return decision

        return Decision(
            action="challenge",
            allow=False,
            reason="unverified",
            ip=ip,
            user_agent=ua,
            response=verification_page(
                api_key=self.api_key,
                sdk_url=self.sdk_url,
                retries=self.retries,
                delay=self.delay,
                challenge_status=self.challenge_status,
            ),
        )

    def _block(self, reason: str, ip: str, user_agent: str) -> Decision:
        response = None
        if self.mode == "block_page":
            response = block_page(sdk_url=self.sdk_url)
        elif self.mode == "silent":
            response = Response(403, {"Content-Type": "application/json", "Cache-Control": "no-store"},
                                '{"error":"blocked"}')
        return Decision(
            action="block",
            verdict="bot",
            allow=False,
            reason=reason,
            ip=ip,
            user_agent=user_agent,
            response=response,
        )

    def selftest(self, request: Request) -> Response:
        """The diagnostic report. Imported lazily to keep the import graph acyclic."""
        from .selftest import render_selftest

        return render_selftest(self, request)


def build_request_from_url(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    remote_addr: str = "",
    raw: Any = None,
) -> Request:
    """A :class:`Request` from an absolute or relative URL.

    For frameworks that hand you a whole URL rather than a path, and for tests.
    """
    parts = urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"

    lowered = {str(k).lower(): v for k, v in (headers or {}).items()}
    if parts.netloc and "host" not in lowered:
        lowered["host"] = parts.netloc

    return Request(
        method=method.upper(),
        path=path,
        headers=lowered,
        remote_addr=remote_addr,
        secure=parts.scheme == "https",
        raw=raw,
    )
