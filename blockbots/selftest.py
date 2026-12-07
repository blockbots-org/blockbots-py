"""Plain-text report of everything that decides whether this installation works.

Exists because the failure modes are silent from outside: an unlisted proxy, a
middleware installed in the wrong order, a dead API key -- each leaves a site that
looks protected and is not. The usual support question is "is it even running", and
this answers it without shell access.

Nothing secret is printed -- no API key, no token contents.
"""

from __future__ import annotations

import sys
import time

from .api import call_verify_bot
from .browser import is_navigation, looks_like_browser, normalize_host
from .ip import is_trusted_proxy, normalize_ip, valid_ip
from .pages import Response
from . import tokens as _tokens


def render_selftest(client, request) -> Response:
    lines: list[str] = []

    def out(label: str, value) -> None:
        lines.append(f"  {label:<22} {value}")

    def yes(ok: bool) -> str:
        return "yes" if ok else "NO"

    headers = request.headers
    ip, ip_source = client.resolve_ip(request)
    ua = request.user_agent
    host_platform = client.host_platform

    lines.append("Blockbots self-test")
    lines.append("")

    lines.append("environment")
    out("python", sys.version.split()[0])
    out("platform", host_platform.name if host_platform else "generic (has a socket)")
    out("cryptography", yes(client.crypto_available))
    out("library active", yes(client.enabled and client.crypto_available))
    out("enabled option", "true" if client.enabled else "false - protection off")
    out(
        "service state",
        "disabled - API rejected the key"
        if client.service_disabled_until > time.time()
        else "ok",
    )

    lines.append("")
    lines.append("this request")
    remote = normalize_ip(request.remote_addr)
    out("socket address", remote or "(none)")
    out(
        "trusted proxy",
        yes(valid_ip(remote) and is_trusted_proxy(remote, client.trusted_proxies)),
    )
    out("resolved client ip", ip)
    # The one line that explains a verification loop: "unresolved" means no token can
    # ever match, and the client is standing aside because of it.
    out("ip came from", ip_source)
    out("looks like a browser", yes(looks_like_browser(ua)))
    out("navigation", yes(is_navigation(headers)))
    out("host", normalize_host(request.host))
    out("path excluded", yes(client.is_excluded(request)))

    # The forwarding headers, so a wrong "resolved client ip" can be traced to the
    # proxy that sent it rather than guessed at.
    for header in (
        "cf-connecting-ip",
        "true-client-ip",
        "x-real-ip",
        "x-forwarded-for",
        "x-vercel-forwarded-for",
    ):
        if headers.get(header):
            out(header, headers[header])

    lines.append("")
    lines.append("token")
    token = _tokens.read_cookie(headers.get("cookie"), client.cookie_name)
    if not token:
        out(f"{client.cookie_name} cookie", "absent - visitor has not been verified yet")
    else:
        result = _tokens.validate_token(
            token, host=request.host, ip=ip, debug=client.debug
        )
        payload = result.payload or _tokens.peek(token)
        out(f"{client.cookie_name} cookie", "present")
        out("accepted", yes(result.ok))
        out("token check", result.reason)
        if result.ok and payload:
            out("verdict", payload.get("verdict", "human"))
            out("action", payload.get("action", "allow"))
        if payload:
            out("aud claim", payload.get("aud", "(missing)"))
            out("ip claim", payload.get("ip", "(missing)"))
            exp = payload.get("exp")
            out(
                "expires in",
                f"{int(exp - time.time())}s"
                if isinstance(exp, (int, float)) and not isinstance(exp, bool)
                else "(missing)",
            )

    lines.append("")
    lines.append("cache")
    out("store", client.store_name)
    try:
        out("entries", len(client.store))  # type: ignore[arg-type]
    except TypeError:
        out("entries", "(n/a)")
    out("ttl", f"{client.cache_ttl}s")

    lines.append("")
    lines.append("api")
    out("url", client.api_url)
    started = time.monotonic()
    result = call_verify_bot(
        url=client.api_url,
        api_key=client.api_key,
        ip=ip,
        user_agent=ua,
        origin=client.origin_for(request),
        timeout=client.timeout,
    )
    out("round trip", f"{(time.monotonic() - started) * 1000:.0f} ms")
    out("reachable", yes(not result.get("error")))
    if result.get("error"):
        out("error", result["error"])
    else:
        out(
            "answered",
            result.get("reason") or ("verified" if result.get("verified") else "(no reason)"),
        )

    return Response(
        status=200,
        headers={
            "Content-Type": "text/plain; charset=UTF-8",
            "Cache-Control": "no-store",
            "X-Robots-Tag": "noindex, nofollow",
        },
        body="\n".join(lines) + "\n",
    )
