"""Hosts that hand the app no socket address.

WSGI and ASGI servers almost always provide one -- gunicorn fills ``REMOTE_ADDR``,
uvicorn fills ``scope["client"]``, and Mangum fills it from the Lambda event -- so
this is a narrower problem in Python than it is in Node. Where it does happen, the
only record of who sent the request is a header.

Trusting a header with no verifiable peer is exactly the hole this library exists not
to have: anyone could pick their own address with one curl flag, which defeats the
verdict cache and the token's IP binding at once. So a header is trusted only on
positive evidence that we are running on the platform that sets it, and only a header
that platform *overwrites in full* on every request -- never one it merely appends to,
where the spoofable end of the chain is a judgement call.

That rules out auto-detecting AWS Lambda behind API Gateway and Google Cloud Run: both
append to ``X-Forwarded-For`` rather than replacing it. Use the ``client_ip`` option
there, which is the application saying "I know where my address comes from".

Named ``hosting`` because the standard library already owns ``platform``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Callable, Mapping


@dataclass(frozen=True)
class Host:
    name: str
    #: Header the platform overwrites on every request.
    header: str
    #: Secondary header, tried only if the first is absent.
    fallback: str | None = None


_CANDIDATES: tuple[tuple[Host, Callable[[Mapping[str, str]], bool]], ...] = (
    (
        # Vercel strips any inbound copy and writes its own.
        Host("vercel", "x-vercel-forwarded-for", "x-real-ip"),
        lambda env: env.get("VERCEL") == "1" or bool(env.get("VERCEL_ENV")),
    ),
    (
        Host("netlify", "x-nf-client-connection-ip"),
        lambda env: env.get("NETLIFY") == "true" or bool(env.get("NETLIFY_DEV")),
    ),
    (
        Host("deno-deploy", "x-forwarded-for"),
        lambda env: bool(env.get("DENO_DEPLOYMENT_ID")),
    ),
)

_resolved: Host | None = None
_resolved_done = False


def detect_host(env: Mapping[str, str] | None = None) -> Host | None:
    """Which platform are we on, if any?

    Resolved once -- an environment variable does not change under a running process.
    Pass ``env`` to ask without caching, which is what the suite does.
    """
    global _resolved, _resolved_done

    if env is not None:
        for host, matches in _CANDIDATES:
            try:
                if matches(env):
                    return host
            except Exception:
                continue
        return None

    if not _resolved_done:
        _resolved = detect_host(os.environ)
        _resolved_done = True
    return _resolved


def reset_host_cache() -> None:
    """Tests only: forget the cached answer."""
    global _resolved, _resolved_done
    _resolved = None
    _resolved_done = False
