"""WSGI middleware: Flask, Bottle, Pyramid, Django under gunicorn/uWSGI.

Wrap your application and the check runs before it, which is the point -- a check
that runs after your view has already answered protects nothing.
"""

from __future__ import annotations

import logging

from .client import Blockbots, Request

logger = logging.getLogger("blockbots")


def request_from_environ(environ: dict) -> Request:
    """A :class:`Request` from a WSGI environ.

    WSGI spells headers ``HTTP_X_FORWARDED_FOR``; everything below expects
    ``x-forwarded-for``.
    """
    headers = {}
    for key, value in environ.items():
        if key.startswith("HTTP_"):
            headers[key[5:].replace("_", "-").lower()] = value
    # These two are not prefixed, by specification.
    if environ.get("CONTENT_TYPE"):
        headers.setdefault("content-type", environ["CONTENT_TYPE"])
    if environ.get("CONTENT_LENGTH"):
        headers.setdefault("content-length", environ["CONTENT_LENGTH"])

    path = environ.get("PATH_INFO", "/") or "/"
    query = environ.get("QUERY_STRING", "")
    if query:
        path = f"{path}?{query}"

    return Request(
        method=(environ.get("REQUEST_METHOD") or "GET").upper(),
        path=path,
        headers=headers,
        remote_addr=environ.get("REMOTE_ADDR", "") or "",
        secure=(environ.get("wsgi.url_scheme") or "http") == "https",
        raw=environ,
    )


class BlockbotsMiddleware:
    """WSGI middleware.

    ::

        from blockbots.wsgi import BlockbotsMiddleware

        app.wsgi_app = BlockbotsMiddleware(app.wsgi_app, api_key="...")
    """

    def __init__(self, app, client: Blockbots | None = None, **options):
        self.app = app
        self.client = client if client is not None else Blockbots(**options)

    def __call__(self, environ, start_response):
        try:
            request = request_from_environ(environ)

            if self.client.is_selftest_request(request):
                # First, because it has to answer "why is nothing happening" even
                # when the library is standing aside.
                return self._send(self.client.selftest(request), environ, start_response)

            decision = self.client.check(request)
            # So a view behind the middleware can read it without redoing the work.
            environ["blockbots.decision"] = decision

            if not decision.allow and decision.response is not None:
                return self._send(decision.response, environ, start_response)
        except Exception:
            # Fail open on a bug in here too: a crash in bot protection must not be an
            # outage for the site it protects.
            logger.exception("Blockbots: internal error, request allowed through")

        return self.app(environ, start_response)

    @staticmethod
    def _send(response, environ, start_response):
        body = b"" if environ.get("REQUEST_METHOD") == "HEAD" else response.body.encode("utf-8")
        headers = list(response.headers.items())
        headers.append(("Content-Length", str(len(body))))
        start_response(f"{response.status} {_reason(response.status)}", headers)
        return [body]


def _reason(status: int) -> str:
    return {200: "OK", 403: "Forbidden", 503: "Service Unavailable"}.get(status, "OK")
