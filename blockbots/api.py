"""POST /v1/verify-bot.

Uses ``urllib`` from the standard library on purpose: a bot-protection client should
not drag ``requests`` or ``httpx`` into every project that installs it. The call is
blocking, so the ASGI middleware runs it in a worker thread.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request


#: Statuses that say nothing about the key: a missing endpoint, a timeout at a proxy,
#: and rate limiting, which is transient by definition.
_NOT_ABOUT_THE_KEY = frozenset({404, 408, 429})


def is_key_problem(status: int) -> bool:
    """Does this status mean "the API is not serving this key"?

    401 and 403 are the documented answers -- revoked or mistyped key, wrong Origin --
    and 402 is what a lapsed subscription looks like anywhere that bills. The rest of
    4xx is included because the alternative is worse: an unrecognised rejection used
    to fall through as if it were a verdict, and every visitor got a verification page
    whose script failed the same way, leaving the site unusable. Standing aside is the
    safe direction, and it is logged either way.
    """
    return 400 <= status < 500 and status not in _NOT_ABOUT_THE_KEY


def call_verify_bot(
    *,
    url: str,
    api_key: str,
    ip: str,
    user_agent: str,
    origin: str,
    timeout: float = 1.5,
) -> dict:
    """The API's own object, or ``{"error": ...}``.

    Every caller fails open on an error, so an unreachable API costs latency and
    nothing else.
    """
    payload = json.dumps({"ua": user_agent, "ip": ip}).encode("utf-8")

    request = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-API-Key": api_key,
            "Origin": origin,
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read()
    except urllib.error.HTTPError as error:
        if is_key_problem(error.code):
            return {"status": False, "error": "unauthorized", "http_status": error.code}
        return {"status": False, "error": "request_failed"}
    except Exception:
        # Timeout, DNS, refused connection, TLS -- all the same to the caller.
        return {"status": False, "error": "request_failed"}

    try:
        data = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {"status": False, "error": "invalid_response"}

    if not isinstance(data, dict):
        return {"status": False, "error": "invalid_response"}

    return data
