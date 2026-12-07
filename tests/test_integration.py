"""The adapters, and the whole thing over real HTTP.

test_unit.py calls ``check()`` directly. These exist to catch what only shows up when
a real server is involved: the socket address, header spelling (WSGI's
``HTTP_X_FORWARDED_FOR`` versus ASGI's byte pairs), and the status and headers that
actually reach the client.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from wsgiref.simple_server import WSGIRequestHandler, make_server

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from blockbots import Blockbots
from blockbots.asgi import BlockbotsMiddleware as AsgiMiddleware
from blockbots.asgi import request_from_scope
from blockbots.wsgi import BlockbotsMiddleware as WsgiMiddleware
from blockbots.wsgi import request_from_environ

CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36"
)
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


# ── Request adapters ──────────────────────────────────────────────────────────


class WsgiAdapter(unittest.TestCase):
    def test_environ_becomes_lowercase_headers(self):
        request = request_from_environ(
            {
                "REQUEST_METHOD": "post",
                "PATH_INFO": "/pricing",
                "QUERY_STRING": "x=1",
                "HTTP_HOST": "example.com",
                "HTTP_USER_AGENT": CHROME,
                "HTTP_X_FORWARDED_FOR": "1.2.3.4",
                "REMOTE_ADDR": "10.0.0.1",
                "wsgi.url_scheme": "https",
                "CONTENT_TYPE": "application/json",
            }
        )

        self.assertEqual(request.method, "POST")
        self.assertEqual(request.path, "/pricing?x=1")
        self.assertEqual(request.path_only, "/pricing")
        self.assertEqual(request.headers["user-agent"], CHROME)
        self.assertEqual(request.headers["x-forwarded-for"], "1.2.3.4")
        self.assertEqual(request.headers["content-type"], "application/json")
        self.assertEqual(request.remote_addr, "10.0.0.1")
        self.assertTrue(request.secure)


class AsgiAdapter(unittest.TestCase):
    def test_scope_becomes_lowercase_headers(self):
        request = request_from_scope(
            {
                "type": "http",
                "method": "get",
                "path": "/pricing",
                "query_string": b"x=1",
                "scheme": "https",
                "client": ("203.0.113.9", 54321),
                "headers": [
                    (b"host", b"example.com"),
                    (b"user-agent", CHROME.encode()),
                    (b"x-forwarded-for", b"1.1.1.1"),
                    (b"x-forwarded-for", b"2.2.2.2"),
                ],
            }
        )

        self.assertEqual(request.method, "GET")
        self.assertEqual(request.path, "/pricing?x=1")
        self.assertEqual(request.remote_addr, "203.0.113.9")
        self.assertTrue(request.secure)
        # Repeated headers join with a comma, as HTTP specifies.
        self.assertEqual(request.headers["x-forwarded-for"], "1.1.1.1, 2.2.2.2")


# ── ASGI middleware ───────────────────────────────────────────────────────────


def run_asgi(app, scope) -> tuple[int, dict, bytes]:
    """Drive an ASGI app once and collect the response."""
    sent: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))

    status = 0
    headers: dict = {}
    body = b""
    for message in sent:
        if message["type"] == "http.response.start":
            status = message["status"]
            headers = {k.decode(): v.decode() for k, v in message["headers"]}
        elif message["type"] == "http.response.body":
            body += message.get("body") or b""
    return status, headers, body


def http_scope(path="/", headers=None, method="GET", client=("203.0.113.9", 1234)):
    base = {"host": "example.com", "accept": "text/html", "sec-fetch-dest": "document"}
    base.update(headers or {})
    return {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": b"",
        "scheme": "https",
        "client": client,
        "headers": [(k.encode(), v.encode()) for k, v in base.items()],
    }


class AsgiMiddlewareTests(unittest.TestCase):
    def setUp(self):
        self.reached = []

        async def app(scope, receive, send):
            self.reached.append(scope.get("path"))
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
            await send({"type": "http.response.body", "body": b"the real site"})

        self.app = app
        self.client = Blockbots(api_key="k", api_url="http://127.0.0.1:1/x", timeout=0.05)

    def test_response_modes_on_json_routes(self):
        from unittest.mock import patch

        for mode in ("silent", "api"):
            for action, verdict in (("allow", "unknown"), ("allow", "bot"), ("block", "bot")):
                with self.subTest(mode=mode, action=action, verdict=verdict):
                    middleware = AsgiMiddleware(self.app, api_key="k", mode=mode)
                    scope = http_scope(method="POST", headers={"user-agent": "curl/8", "accept": "application/json"})
                    with patch("blockbots.client.call_verify_bot", return_value={"action": action, "verdict": verdict}):
                        status, headers, body = run_asgi(middleware, scope)
                    decision = scope["blockbots.decision"]
                    self.assertEqual((decision.action, decision.verdict), (action, verdict))
                    if mode == "silent" and action == "block":
                        self.assertEqual((status, body), (403, b'{"error":"blocked"}'))
                        self.assertEqual(headers["Content-Type"], "application/json")
                    else:
                        self.assertEqual((status, body), (200, b"the real site"))
                        self.assertIsNone(decision.response)

    @mock.patch("blockbots.client.call_verify_bot", new=mock.Mock(return_value={"verified": False}))
    def test_challenge_is_served_instead_of_the_app(self):
        middleware = AsgiMiddleware(self.app, client=self.client)
        status, headers, body = run_asgi(middleware, http_scope(headers={"user-agent": CHROME}))

        self.assertEqual(status, 200)
        self.assertIn("Site Verification", body.decode())
        self.assertNotIn("the real site", body.decode())
        self.assertIn("no-store", headers["Cache-Control"])
        self.assertEqual(self.reached, [], "the app must not run")

    def test_post_reaches_the_app(self):
        middleware = AsgiMiddleware(self.app, client=self.client)
        status, _headers, body = run_asgi(
            middleware, http_scope(method="POST", headers={"user-agent": CHROME})
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, b"the real site")
        self.assertEqual(self.reached, ["/"])

    def test_decision_is_left_on_the_scope(self):
        seen = {}

        async def app(scope, receive, send):
            seen["decision"] = scope.get("blockbots.decision")
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        middleware = AsgiMiddleware(app, client=self.client)
        run_asgi(middleware, http_scope(method="POST", headers={"user-agent": CHROME}))

        self.assertIsNotNone(seen["decision"])
        self.assertEqual(seen["decision"].ip, "203.0.113.9")

    def test_websockets_pass_untouched(self):
        async def ws(scope, receive, send):
            self.reached.append("ws")

        middleware = AsgiMiddleware(ws, client=self.client)
        asyncio.run(middleware({"type": "websocket"}, None, None))
        self.assertEqual(self.reached, ["ws"])

    def test_internal_error_fails_open(self):
        broken = Blockbots(api_key="k")
        broken.check = lambda request: (_ for _ in ()).throw(RuntimeError("boom"))

        middleware = AsgiMiddleware(self.app, client=broken)
        with self.assertLogs("blockbots", level="ERROR"):
            status, _headers, body = run_asgi(middleware, http_scope(headers={"user-agent": CHROME}))

        self.assertEqual(status, 200)
        self.assertEqual(body, b"the real site")


# ── End to end over real HTTP ─────────────────────────────────────────────────


class QuietWSGIHandler(WSGIRequestHandler):
    def log_message(self, *args):  # noqa: D102 - keep the test output readable
        pass


class ApiStand:
    """A stand that mimics /v1/verify-bot and records what it was asked."""

    def __init__(self, answer: dict, status: int = 200):
        self.seen: list[dict] = []
        stand = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                # Lower-cased: clients are free to send any casing, and urllib
                # rewrites "X-API-Key" to "X-api-key" on the way out.
                stand.seen.append(
                    {
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": json.loads(body or b"{}"),
                    }
                )
                payload = json.dumps(answer).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}/v1/verify-bot"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Site:
    """A WSGI site behind the middleware."""

    def __init__(self, **options):
        def app(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"the real site"]

        self.client = Blockbots(**options)
        wrapped = WsgiMiddleware(app, client=self.client)
        self.server = make_server("127.0.0.1", 0, wrapped, handler_class=QuietWSGIHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def request(self, path="/", headers=None, method="GET", data=None):
        host, port = self.server.server_address
        request = urllib.request.Request(
            f"http://{host}:{port}{path}",
            headers=headers or {},
            method=method,
            data=data,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, dict(response.headers), response.read().decode()
        except urllib.error.HTTPError as error:
            return error.code, dict(error.headers), error.read().decode()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class EndToEnd(unittest.TestCase):
    def test_browser_navigation_gets_the_challenge_not_the_site(self):
        api = ApiStand({"status": True, "verified": False, "reason": "not_bot"})
        site = Site(api_key="test-key", api_url=api.url)
        try:
            status, headers, body = site.request(
                headers={"User-Agent": CHROME, "Accept": "text/html", "Sec-Fetch-Dest": "document"}
            )
            self.assertEqual(status, 200)
            self.assertIn("Site Verification", body)
            self.assertNotIn("the real site", body)
            self.assertIn("no-store", headers["Cache-Control"])
            self.assertEqual(headers["X-Robots-Tag"], "noindex, nofollow")

            self.assertIn('withJwt: "decision"', body)
            self.assertEqual(len(api.seen), 0)
            site.request(headers={"User-Agent": CHROME, "Accept": "text/html", "Sec-Fetch-Dest": "document"})
            self.assertEqual(len(api.seen), 0)
        finally:
            site.close()
            api.close()

    def test_post_reaches_the_site(self):
        api = ApiStand({"status": True, "verified": False, "reason": "not_bot"})
        site = Site(api_key="test-key", api_url=api.url)
        try:
            status, _headers, body = site.request(
                "/submit",
                headers={"User-Agent": CHROME, "Accept": "text/html", "Content-Type": "application/x-www-form-urlencoded"},
                method="POST",
                data=b"a=1",
            )
            self.assertEqual(status, 200)
            self.assertEqual(body, "the real site")
        finally:
            site.close()
            api.close()

    def test_fake_crawler_gets_403_and_the_api_is_asked_once(self):
        api = ApiStand({"status": True, "verified": False, "reason": "fake_googlebot"})
        site = Site(api_key="test-key", api_url=api.url)
        try:
            headers = {"User-Agent": GOOGLEBOT, "Accept": "text/html"}
            first = site.request(headers=headers)
            self.assertEqual(first[0], 403)
            self.assertIn("Access Denied", first[2])

            second = site.request(headers=headers)
            self.assertEqual(second[0], 403)
            self.assertEqual(len(api.seen), 1, "the verdict should come from cache")

            # The API is asked about the right thing: ua and ip in the body, key and
            # Origin in the headers -- production reads all four.
            asked = api.seen[0]
            self.assertEqual(asked["body"]["ua"], GOOGLEBOT)
            self.assertEqual(asked["body"]["ip"], "127.0.0.1")
            self.assertEqual(asked["headers"]["x-api-key"], "test-key")
            self.assertRegex(asked["headers"]["origin"], r"^http://127\.0\.0\.1:\d+$")
        finally:
            site.close()
            api.close()

    def test_verified_crawler_gets_the_site(self):
        api = ApiStand({"status": True, "verified": True, "reason": "googlebot"})
        site = Site(api_key="test-key", api_url=api.url)
        try:
            status, _headers, body = site.request(headers={"User-Agent": GOOGLEBOT, "Accept": "text/html"})
            self.assertEqual(status, 200)
            self.assertEqual(body, "the real site")
        finally:
            site.close()
            api.close()

    def test_dead_key_leaves_the_site_serving(self):
        api = ApiStand({"detail": "invalid key"}, status=401)
        site = Site(api_key="test-key", api_url=api.url)
        try:
            with self.assertLogs("blockbots", level="ERROR"):
                bot = site.request(headers={"User-Agent": "curl/8.7.1", "Accept": "text/html"})
            self.assertEqual(bot[0], 200)
            self.assertEqual(bot[2], "the real site")

            # And the visitor who would otherwise be stuck on an unpassable page.
            person = site.request(
                headers={"User-Agent": CHROME, "Accept": "text/html", "Sec-Fetch-Dest": "document"}
            )
            self.assertEqual(person[0], 200)
            self.assertEqual(person[2], "the real site")
        finally:
            site.close()
            api.close()

    def test_unreachable_api_fails_open(self):
        site = Site(api_key="test-key", api_url="http://127.0.0.1:1/dead", timeout=0.1)
        try:
            status, _headers, body = site.request(headers={"User-Agent": "curl/8.7.1", "Accept": "text/html"})
            self.assertEqual(status, 200)
            self.assertEqual(body, "the real site")
        finally:
            site.close()

    def test_selftest_over_http(self):
        api = ApiStand({"status": True, "verified": False, "reason": "not_bot"})
        on = Site(api_key="test-key", api_url=api.url, selftest="a-long-secret")
        try:
            status, headers, body = on.request(
                "/?bb-selftest=a-long-secret", headers={"User-Agent": CHROME, "Accept": "text/html"}
            )
            self.assertEqual(status, 200)
            self.assertIn("text/plain", headers["Content-Type"])
            self.assertIn("Blockbots self-test", body)
            self.assertRegex(body, r"resolved client ip\s+127\.0\.0\.1")
            self.assertRegex(body, r"ip came from\s+socket")
            self.assertNotIn("test-key", body)

            wrong = on.request(
                "/?bb-selftest=nope",
                headers={"User-Agent": CHROME, "Accept": "text/html", "Sec-Fetch-Dest": "document"},
            )
            self.assertIn("Site Verification", wrong[2])
        finally:
            on.close()

        off = Site(api_key="test-key", api_url=api.url)
        try:
            body = off.request(
                "/?bb-selftest=a-long-secret",
                headers={"User-Agent": CHROME, "Accept": "text/html", "Sec-Fetch-Dest": "document"},
            )[2]
            self.assertIn("Site Verification", body, "the endpoint must not exist without the secret")
        finally:
            off.close()
            api.close()

    def test_excluded_path_is_served_even_to_a_blocked_crawler(self):
        api = ApiStand({"status": True, "verified": False, "reason": "fake_googlebot"})
        site = Site(api_key="test-key", api_url=api.url, exclude=["/webhooks"])
        try:
            headers = {"User-Agent": GOOGLEBOT, "Accept": "text/html"}
            excluded = site.request("/webhooks/stripe", headers=headers)
            self.assertEqual(excluded[0], 200)
            self.assertEqual(excluded[2], "the real site")
            self.assertEqual(api.seen, [])

            self.assertEqual(site.request("/", headers=headers)[0], 403)
        finally:
            site.close()
            api.close()

    def test_head_request_gets_headers_without_a_body(self):
        api = ApiStand({"status": True, "verified": False, "reason": "not_bot"})
        site = Site(api_key="test-key", api_url=api.url)
        try:
            status, headers, body = site.request(
                headers={"User-Agent": CHROME, "Accept": "text/html", "Sec-Fetch-Dest": "document"},
                method="HEAD",
            )
            self.assertEqual(status, 200)
            self.assertEqual(body, "")
            self.assertIn("no-store", headers["Cache-Control"])
        finally:
            site.close()
            api.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
