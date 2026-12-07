"""ASGI middleware: FastAPI, Starlette, Litestar, Django under uvicorn.

The verify-bot call is blocking ``urllib``, so ``check()`` runs in a worker thread --
blocking the event loop for the duration of an HTTP round trip would stall every other
request on the process.
"""

from __future__ import annotations

import asyncio
import logging

from .client import Blockbots, Request

logger = logging.getLogger("blockbots")


def request_from_scope(scope: dict) -> Request:
    """A :class:`Request` from an ASGI scope. Header names arrive lower-cased."""
    headers = {}
    for raw_key, raw_value in scope.get("headers") or ():
        key = raw_key.decode("latin-1").lower()
        value = raw_value.decode("latin-1")
        # Repeated headers join with a comma, as HTTP specifies.
        headers[key] = f"{headers[key]}, {value}" if key in headers else value

    path = scope.get("path", "/") or "/"
    query = (scope.get("query_string") or b"").decode("latin-1")
    if query:
        path = f"{path}?{query}"

    client = scope.get("client")
    remote_addr = client[0] if client else ""

    return Request(
        method=(scope.get("method") or "GET").upper(),
        path=path,
        headers=headers,
        remote_addr=remote_addr or "",
        secure=scope.get("scheme") in ("https", "wss"),
        raw=scope,
    )


class BlockbotsMiddleware:
    """ASGI middleware.

    ::

        from blockbots.asgi import BlockbotsMiddleware

        app = FastAPI()
        app.add_middleware(BlockbotsMiddleware, api_key="...")
    """

    def __init__(self, app, client: Blockbots | None = None, **options):
        self.app = app
        self.client = client if client is not None else Blockbots(**options)

    async def __call__(self, scope, receive, send):
        # Websockets and lifespan events are not navigations and have no page to
        # serve; let them past untouched.
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)

        try:
            request = request_from_scope(scope)

            if self.client.is_selftest_request(request):
                response = await asyncio.to_thread(self.client.selftest, request)
                return await self._send(response, request, send)

            decision = await asyncio.to_thread(self.client.check, request)
            scope["blockbots.decision"] = decision

            if not decision.allow and decision.response is not None:
                return await self._send(decision.response, request, send)
        except Exception:
            # Fail open: a crash in bot protection must not be an outage for the site.
            logger.exception("Blockbots: internal error, request allowed through")

        return await self.app(scope, receive, send)

    @staticmethod
    async def _send(response, request: Request, send) -> None:
        body = b"" if request.method == "HEAD" else response.body.encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": response.status,
                "headers": [
                    (key.encode("latin-1"), str(value).encode("latin-1"))
                    for key, value in response.headers.items()
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
