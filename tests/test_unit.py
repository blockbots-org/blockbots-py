"""Unit tests. Standard-library ``unittest`` so they run with nothing installed."""

from __future__ import annotations

import base64
import json
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from blockbots import (
    Blockbots,
    MemoryStore,
    Request,
    build_request_from_url,
    cache_key,
    fnv1a64,
    get_ip,
    is_navigation,
    looks_like_browser,
    normalize_host,
    normalize_ip,
)
from blockbots.hosting import detect_host
from blockbots.ip import ip_in_range
from blockbots.tokens import read_cookie, validate_token

CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36"
)

BROWSERS = [
    CHROME,
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.6 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:130.0) Gecko/20100101 Firefox/130.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; SM-S911B) AppleWebKit/537.36 "
    "(KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36 Edg/129.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 OPR/111.0.0.0",
]

GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

NON_BROWSERS = [
    GOOGLEBOT,
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; Googlebot/2.1; "
    "+http://www.google.com/bot.html) Safari/537.36",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)",
    "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
    "Twitterbot/1.0",
    "curl/8.7.1",
    "Wget/1.21.4",
    "python-requests/2.32.3",
    "python-urllib3/2.2.1",
    "Go-http-client/1.1",
    "PostmanRuntime/7.42.0",
    "Mozilla/5.0",
    "Scrapy/2.11.0 (+https://scrapy.org)",
    "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
    "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)",
    "Site24x7 monitor",
    "Nmap Scripting Engine scanner",
    "",
]


def offline_client(**options) -> Blockbots:
    """A client whose API is unreachable, so decisions are purely local."""
    defaults = {
        "api_key": "test-key",
        "api_url": "http://127.0.0.1:1/unreachable",
        "timeout": 0.05,
    }
    defaults.update(options)
    return Blockbots(**defaults)


def browser_request(path: str = "/", **headers) -> Request:
    base = {
        "host": "example.com",
        "accept": "text/html",
        "sec-fetch-dest": "document",
        "user-agent": CHROME,
    }
    base.update({k.replace("_", "-"): v for k, v in headers.items()})
    return Request(method="GET", path=path, headers=base, remote_addr="203.0.113.9")


class BrowserHeuristic(unittest.TestCase):
    def test_real_browsers_pass(self):
        for ua in BROWSERS:
            self.assertTrue(looks_like_browser(ua), ua)

    def test_crawlers_and_tooling_fail(self):
        for ua in NON_BROWSERS:
            self.assertFalse(looks_like_browser(ua), ua)

    def test_self_identified_crawler_with_browser_tokens_fails(self):
        # Googlebot's UA names Safari and KHTML; the bot marker has to win, or the
        # crawler gets the interstitial and the site drops out of the index.
        ua = (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; "
            "Googlebot/2.1; +http://www.google.com/bot.html) Safari/537.36"
        )
        self.assertFalse(looks_like_browser(ua))

    def test_none_is_not_a_browser(self):
        self.assertFalse(looks_like_browser(None))


class Navigation(unittest.TestCase):
    def test_only_documents_are_navigations(self):
        self.assertTrue(is_navigation({"sec-fetch-dest": "document"}))
        for dest in ("empty", "image", "iframe", "script"):
            self.assertFalse(is_navigation({"sec-fetch-dest": dest}), dest)
        # sec-fetch-dest wins over the legacy hints when present.
        self.assertFalse(is_navigation({"sec-fetch-dest": "empty", "accept": "text/html"}))
        self.assertFalse(is_navigation({"x-requested-with": "XMLHttpRequest"}))
        self.assertTrue(is_navigation({"accept": "text/html,application/xhtml+xml"}))
        self.assertFalse(is_navigation({"accept": "application/json"}))
        self.assertTrue(is_navigation({}))


class IpResolution(unittest.TestCase):
    def test_headers_from_untrusted_public_peer_are_ignored(self):
        ip = get_ip("203.0.113.9", {"x-forwarded-for": "1.2.3.4", "cf-connecting-ip": "5.6.7.8"})
        self.assertEqual(ip, "203.0.113.9")

    def test_private_peer_is_trusted_with_no_configuration(self):
        self.assertEqual(get_ip("172.17.0.1", {"x-forwarded-for": "198.51.100.7"}), "198.51.100.7")
        self.assertEqual(get_ip("127.0.0.1", {"x-real-ip": "198.51.100.7"}), "198.51.100.7")
        self.assertEqual(get_ip("10.1.2.3", {"cf-connecting-ip": "198.51.100.7"}), "198.51.100.7")
        self.assertEqual(get_ip("::1", {"x-forwarded-for": "198.51.100.7"}), "198.51.100.7")

    def test_cloudflare_trusted_other_cdns_not(self):
        self.assertEqual(get_ip("162.158.1.1", {"cf-connecting-ip": "198.51.100.7"}), "198.51.100.7")
        self.assertEqual(get_ip("2606:4700::1", {"cf-connecting-ip": "198.51.100.7"}), "198.51.100.7")
        self.assertEqual(get_ip("99.84.1.1", {"cf-connecting-ip": "198.51.100.7"}), "99.84.1.1")

    def test_trusted_proxies_in_either_spelling(self):
        self.assertEqual(
            get_ip("99.84.1.1", {"x-real-ip": "198.51.100.7"}, "99.84.0.0/16"), "198.51.100.7"
        )
        self.assertEqual(
            get_ip("99.84.1.1", {"x-real-ip": "198.51.100.7"}, ["99.84.1.1"]), "198.51.100.7"
        )

    def test_forwarded_for_read_right_to_left(self):
        # The client wrote the left-hand entries; only the rightmost non-proxy entry
        # was vouched for by our own infrastructure.
        ip = get_ip("10.0.0.1", {"x-forwarded-for": "1.1.1.1, 198.51.100.7, 10.0.0.2"})
        self.assertEqual(ip, "198.51.100.7")

    def test_spoofed_private_chain_falls_back_to_peer(self):
        self.assertEqual(get_ip("10.0.0.1", {"x-forwarded-for": "10.9.9.9, 192.168.5.5"}), "10.0.0.1")

    def test_unresolvable_peer_is_unknown(self):
        self.assertEqual(get_ip("", {}), "unknown")
        self.assertEqual(get_ip(None, {}), "unknown")
        self.assertEqual(get_ip("not-an-ip", {}), "unknown")

    def test_normalisation(self):
        self.assertEqual(normalize_ip("1.2.3.4:8080"), "1.2.3.4")
        self.assertEqual(normalize_ip("[2606:4700::1]:443"), "2606:4700::1")
        self.assertEqual(normalize_ip("::ffff:203.0.113.9"), "203.0.113.9")
        # A server on an IPv6 listener reports IPv4 clients this way; the API, the
        # cache and the token's ip claim all speak the dotted quad.
        self.assertEqual(get_ip("::ffff:203.0.113.9", {}), "203.0.113.9")

    def test_ranges_do_not_cross_families(self):
        self.assertFalse(ip_in_range("1.2.3.4", "::1/128"))
        self.assertFalse(ip_in_range("::1", "10.0.0.0/8"))
        self.assertFalse(ip_in_range("172.15.255.255", "172.16.0.0/12"))
        self.assertTrue(ip_in_range("172.16.0.0", "172.16.0.0/12"))
        self.assertTrue(ip_in_range("172.31.255.255", "172.16.0.0/12"))
        self.assertFalse(ip_in_range("172.32.0.0", "172.16.0.0/12"))
        self.assertTrue(ip_in_range("1.2.3.4", "1.2.3.4"))
        self.assertFalse(ip_in_range("1.2.3.4", "garbage"))


TEST_KEY = Ed25519PrivateKey.generate()
TEST_PUB = TEST_KEY.public_key()


def mint(payload: dict, *, alg: str = "EdDSA", key=None) -> str:
    def b64(data: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    head = b64({"alg": alg, "typ": "JWT"})
    body = b64(payload)
    signing_key = key or TEST_KEY
    signature = signing_key.sign(f"{head}.{body}".encode("ascii"))
    return f"{head}.{body}.{base64.urlsafe_b64encode(signature).decode().rstrip('=')}"


def future() -> int:
    return int(time.time()) + 86_400


CONTEXT = {"host": "example.com", "ip": "198.51.100.7", "public_key": TEST_PUB}


class Tokens(unittest.TestCase):
    def test_well_formed_token_is_accepted(self):
        token = mint({"aud": "example.com", "ip": "198.51.100.7", "exp": future()})
        self.assertTrue(validate_token(token, **CONTEXT).ok)

    def test_aud_is_checked(self):
        # One keypair signs for every tenant, so a valid signature alone proves
        # nothing about which site the token was for.
        token = mint({"aud": "attacker.example", "ip": "198.51.100.7", "exp": future()})
        self.assertEqual(validate_token(token, **CONTEXT).reason, "wrong_aud")

    def test_missing_aud_is_rejected(self):
        token = mint({"ip": "198.51.100.7", "exp": future()})
        self.assertEqual(validate_token(token, **CONTEXT).reason, "wrong_aud")

    def test_aud_compared_in_normalised_spelling(self):
        token = mint({"aud": "WWW.Example.com", "ip": "198.51.100.7", "exp": future()})
        result = validate_token(
            token, host="example.com:8443", ip="198.51.100.7", public_key=TEST_PUB
        )
        self.assertTrue(result.ok)

    def test_expired_token_is_rejected(self):
        token = mint({"aud": "example.com", "ip": "198.51.100.7", "exp": future() - 90_000})
        self.assertEqual(validate_token(token, **CONTEXT).reason, "expired")

    def test_ip_binding_enforced_and_debug_lifts_it(self):
        token = mint({"aud": "example.com", "ip": "203.0.113.1", "exp": future()})
        self.assertEqual(validate_token(token, **CONTEXT).reason, "wrong_ip")
        self.assertTrue(
            validate_token(
                token, host="example.com", ip="198.51.100.7", debug=True, public_key=TEST_PUB
            ).ok
        )

    def test_tokens_fail_closed(self):
        claims = {"aud": "example.com", "ip": "198.51.100.7", "exp": future()}

        # alg must say EdDSA explicitly.
        for alg in ("none", "HS256", "RS256"):
            self.assertEqual(validate_token(mint(claims, alg=alg), **CONTEXT).reason, "bad_alg", alg)

        # Signed by someone else's key.
        other = Ed25519PrivateKey.generate()
        self.assertEqual(
            validate_token(mint(claims, key=other), **CONTEXT).reason, "bad_signature"
        )

        # A payload swapped after signing.
        token = mint(claims)
        head, _, signature = token.split(".")
        forged_payload = (
            base64.urlsafe_b64encode(json.dumps({**claims, "ip": "1.1.1.1"}).encode())
            .decode()
            .rstrip("=")
        )
        self.assertEqual(
            validate_token(f"{head}.{forged_payload}.{signature}", **CONTEXT).reason,
            "bad_signature",
        )

        for junk in ("", "x", "a.b", "a.b.c.d", "....", "not-a-token"):
            self.assertFalse(validate_token(junk, **CONTEXT).ok, junk)

        # A non-numeric exp must not raise.
        self.assertEqual(
            validate_token(
                mint({"aud": "example.com", "ip": "198.51.100.7", "exp": "soon"}), **CONTEXT
            ).reason,
            "expired",
        )

    def test_production_key_rejects_foreign_tokens_without_raising(self):
        token = mint({"aud": "example.com", "ip": "198.51.100.7", "exp": future()})
        self.assertEqual(
            validate_token(token, host="example.com", ip="198.51.100.7").reason, "bad_signature"
        )

    def test_cookie_is_read_among_others(self):
        self.assertEqual(read_cookie("a=1; __bbjwt=abc.def.ghi; b=2"), "abc.def.ghi")
        self.assertEqual(read_cookie("__bbjwt=abc"), "abc")
        self.assertEqual(read_cookie('__bbjwt="quoted"'), "quoted")
        self.assertEqual(read_cookie("other=1"), "")
        self.assertEqual(read_cookie(""), "")
        self.assertEqual(read_cookie(None), "")
        # A name that merely contains ours must not match.
        self.assertEqual(read_cookie("x__bbjwt=nope"), "")
        # A sibling cookie with an awkward name must not take ours down with it.
        self.assertEqual(read_cookie("bad name=1; __bbjwt=ok"), "ok")


class Cache(unittest.TestCase):
    def test_fnv1a64_matches_canonical_vectors(self):
        # Which is what PHP's hash('fnv1a64', ...) produces, so one Redis can serve
        # the PHP, Node and Python clients together.
        self.assertEqual(fnv1a64(""), "cbf29ce484222325")
        self.assertEqual(fnv1a64("a"), "af63dc4c8601ec8c")
        self.assertEqual(fnv1a64("foobar"), "85944171f73967e8")

    def test_key_covers_ip_and_user_agent(self):
        # On IP alone, one verdict leaked onto every other client behind the address.
        a = cache_key("1.2.3.4", "curl/8.7.1")
        b = cache_key("1.2.3.4", "python-requests/2.32.3")
        c = cache_key("5.6.7.8", "curl/8.7.1")
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertEqual(a, cache_key("1.2.3.4", "curl/8.7.1"))
        self.assertRegex(a, r"^bb2_bot_[0-9a-f]{16}$")

    def test_memory_store_expires_and_stays_bounded(self):
        store = MemoryStore(max_entries=3)
        store.set("k", "allowed", 60)
        self.assertEqual(store.get("k"), "allowed")

        store.set("gone", "allowed", -1)
        self.assertIsNone(store.get("gone"))

        for i in range(10):
            store.set(f"k{i}", "allowed", 60)
        self.assertLessEqual(len(store), 3)


class Hosts(unittest.TestCase):
    def test_detected_from_environment_not_the_request(self):
        self.assertEqual(detect_host({"VERCEL": "1"}).name, "vercel")
        self.assertEqual(detect_host({"VERCEL_ENV": "production"}).name, "vercel")
        self.assertEqual(detect_host({"NETLIFY": "true"}).name, "netlify")
        self.assertEqual(detect_host({"DENO_DEPLOYMENT_ID": "x"}).name, "deno-deploy")
        self.assertIsNone(detect_host({}))
        # An ordinary server is not a platform, whatever the request claims.
        self.assertIsNone(detect_host({"PATH": "/usr/bin"}))


class Hosts2(unittest.TestCase):
    def test_lambda_and_cloud_run_are_not_auto_detected(self):
        # Both append to X-Forwarded-For rather than overwriting it, so there is no
        # unspoofable end of the chain to read. client_ip is the answer there.
        self.assertIsNone(detect_host({"AWS_LAMBDA_FUNCTION_NAME": "f"}))
        self.assertIsNone(detect_host({"K_SERVICE": "svc"}))


class Decisions(unittest.TestCase):
    def test_signed_actions_in_all_response_modes(self):
        claims = {"aud": "/decision/example.com", "ip": "203.0.113.9", "exp": future(), "verdict": "bot"}
        with mock.patch("blockbots.tokens._production_public_key", return_value=TEST_PUB), mock.patch("blockbots.client.call_verify_bot") as api:
            for mode in ("api", "block_page", "silent"):
                for action in ("allow", "block"):
                    token = mint({**claims, "action": action})
                    decision = offline_client(mode=mode).check(browser_request(cookie="__bbjwt=" + token))
                    self.assertEqual((decision.action, decision.verdict), (action, "bot"))
                    if action == "block" and mode != "api":
                        self.assertEqual(decision.response.status, 403)
                    else:
                        self.assertIsNone(decision.response)
            self.assertEqual(offline_client(mode="api").check(browser_request()).verdict, "unknown")
            api.assert_not_called()

    def test_bot_token_requires_policy_audience_and_explicit_action(self):
        claims = {"aud": "/decision/example.com", "ip": "198.51.100.7", "exp": future(), "verdict": "bot"}
        for extra in ({}, {"aud": "example.com", "action": "allow"}, {"aud": "/decision/other.test", "action": "allow"}):
            self.assertFalse(validate_token(mint({**claims, **extra}), **CONTEXT).ok)


    @mock.patch("blockbots.client.call_verify_bot", new=mock.Mock(return_value={"verified": False}))
    def test_unverified_browser_navigation_gets_the_challenge(self):
        decision = offline_client().check(browser_request())
        self.assertEqual(decision.action, "challenge")
        self.assertEqual(decision.response.status, 200)
        self.assertIn("no-store", decision.response.headers["Cache-Control"])
        self.assertEqual(decision.response.headers["X-Robots-Tag"], "noindex, nofollow")
        self.assertIn("blockbots.esm.js", decision.response.body)

    def test_challenge_only_for_get_and_head_navigations(self):
        client = offline_client()
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            request = Request(
                method=method,
                headers={"host": "example.com", "accept": "text/html", "user-agent": CHROME},
                remote_addr="203.0.113.9",
            )
            decision = client.check(request)
            self.assertEqual(decision.action, "allow", method)
            self.assertEqual(decision.reason, "not_a_navigation")

        xhr = client.check(
            Request(
                headers={
                    "host": "example.com",
                    "user-agent": CHROME,
                    "sec-fetch-dest": "empty",
                    "accept": "application/json",
                },
                remote_addr="203.0.113.9",
            )
        )
        self.assertEqual(xhr.reason, "not_a_navigation")

    @mock.patch("blockbots.client.call_verify_bot", new=mock.Mock(return_value={"verified": False}))
    def test_challenge_status_503_and_a_typo(self):
        decision = offline_client(challenge_status=503).check(browser_request())
        self.assertEqual(decision.response.status, 503)
        self.assertEqual(decision.response.headers["Retry-After"], "30")

        typo = offline_client(challenge_status=418).check(browser_request())
        self.assertEqual(typo.response.status, 200)
        self.assertNotIn("Retry-After", typo.response.headers)

    def test_empty_user_agent_is_not_looked_up_as_a_verdict(self):
        # The API answers "missing useragent", which is not a verdict but reads as one.
        client = offline_client()
        with mock.patch(
            "blockbots.client.call_verify_bot",
            return_value={"status": True, "verified": False, "reason": "not_bot"},
        ) as called:
            decision = client.check(
                Request(headers={"host": "example.com", "accept": "text/html"}, remote_addr="203.0.113.9")
            )
            called.assert_not_called()

        self.assertEqual(decision.action, "challenge")
        self.assertEqual(decision.reason, "unverified")

    def test_unreachable_api_fails_open(self):
        decision = offline_client().check(
            Request(
                headers={"host": "example.com", "accept": "application/json", "user-agent": "curl/8.7.1"},
                remote_addr="203.0.113.9",
            )
        )
        self.assertEqual(decision.action, "allow")
        self.assertEqual(decision.reason, "api_request_failed")

    def test_cached_verdict_short_circuits_the_api(self):
        client = offline_client()
        ua = "curl/8.7.1"
        request = Request(headers={"host": "example.com", "user-agent": ua}, remote_addr="203.0.113.9")

        client.store.set(cache_key("203.0.113.9", ua), "disallowed", 60)
        blocked = client.check(request)
        self.assertEqual(blocked.action, "block")
        self.assertEqual(blocked.response.status, 403)
        self.assertIn("no-store", blocked.response.headers["Cache-Control"])

        client.store.set(cache_key("203.0.113.9", ua), "allowed", 60)
        self.assertEqual(client.check(request).reason, "cached_allowed")

    def test_not_bot_is_not_a_verdict(self):
        # A miss by the browser heuristic, not a crawler that failed its check.
        client = offline_client()
        with mock.patch(
            "blockbots.client.call_verify_bot",
            return_value={"status": True, "verified": False, "reason": "not_bot"},
        ):
            decision = client.check(
                Request(
                    headers={
                        "host": "example.com",
                        "accept": "application/json",
                        "user-agent": "SomeNewTool/1.0",
                    },
                    remote_addr="203.0.113.9",
                )
            )
        self.assertEqual(decision.action, "allow")

    def test_failed_crawler_is_blocked_and_cached(self):
        client = offline_client()
        request = Request(
            headers={"host": "example.com", "user-agent": GOOGLEBOT}, remote_addr="203.0.113.9"
        )
        with mock.patch(
            "blockbots.client.call_verify_bot",
            return_value={"status": True, "verified": False, "reason": "fake_googlebot"},
        ) as called:
            first = client.check(request)
            second = client.check(request)
            self.assertEqual(called.call_count, 1, "the second request should hit the cache")

        self.assertEqual(first.action, "block")
        self.assertEqual(first.reason, "fake_googlebot")
        self.assertEqual(second.action, "block")

    def test_verified_crawler_is_let_through(self):
        with mock.patch(
            "blockbots.client.call_verify_bot",
            return_value={"status": True, "verified": True, "reason": "googlebot"},
        ):
            decision = offline_client().check(
                Request(headers={"host": "example.com", "user-agent": GOOGLEBOT}, remote_addr="203.0.113.9")
            )
        self.assertEqual(decision.reason, "verified_bot")

    def test_rejected_key_disables_protection_instead_of_the_site(self):
        client = offline_client()
        with mock.patch(
            "blockbots.client.call_verify_bot",
            return_value={"status": False, "error": "unauthorized"},
        ) as called:
            bot = client.check(
                Request(headers={"host": "example.com", "user-agent": "curl/8.7.1"}, remote_addr="203.0.113.9")
            )
            self.assertEqual(bot.reason, "unauthorized")

            # And an ordinary visitor is no longer sent to a page they can never pass.
            person = client.check(browser_request())
            self.assertEqual(person.reason, "service_disabled")
            self.assertEqual(called.call_count, 1, "a dead key must not be retried every request")

    def test_disabled_stands_aside(self):
        decision = offline_client(enabled=False).check(browser_request())
        self.assertEqual(decision.reason, "disabled")

    @mock.patch("blockbots.client.call_verify_bot", new=mock.Mock(return_value={"verified": False}))
    def test_excluded_paths(self):
        import re as _re

        client = offline_client(
            exclude=[
                "/webhooks",
                _re.compile(r"^/admin/"),
                lambda request: request.headers.get("x-internal") == "1",
            ]
        )

        for path in ("/webhooks", "/webhooks/stripe", "/admin/", "/admin/users?q=1"):
            self.assertEqual(client.check(browser_request(path)).reason, "excluded", path)

        # A prefix must not match a sibling starting with the same characters.
        self.assertEqual(client.check(browser_request("/webhooks-public")).action, "challenge")

        self.assertEqual(client.check(browser_request("/", x_internal="1")).reason, "excluded")

    def test_api_key_is_required(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "api_key is required"):
                Blockbots()

    def test_api_key_from_environment(self):
        with mock.patch.dict(os.environ, {"BLOCKBOTS_API_KEY": "from-env"}, clear=True):
            self.assertEqual(Blockbots().api_key, "from-env")


class UnresolvedAddress(unittest.TestCase):
    """The loop: with no address the token can never match, so never challenge."""

    def test_no_socket_and_no_platform_stands_aside(self):
        client = offline_client()
        request = build_request_from_url(
            "https://example.com/",
            headers={"user-agent": CHROME, "accept": "text/html", "sec-fetch-dest": "document"},
        )
        with self.assertLogs("blockbots", level="ERROR") as logs:
            decision = client.check(request)

        self.assertEqual(decision.action, "allow")
        self.assertEqual(decision.reason, "ip_unresolved")
        self.assertEqual(decision.ip, "unknown")
        self.assertTrue(any("client_ip" in line for line in logs.output), "must not be silent")

    def test_bot_is_still_blocked_without_an_address(self):
        # Standing aside applies to the challenge page only: a crawler the API has
        # already ruled on does not need an address to be refused.
        request = build_request_from_url(
            "https://example.com/", headers={"user-agent": GOOGLEBOT, "accept": "text/html"}
        )
        with mock.patch(
            "blockbots.client.call_verify_bot",
            return_value={"status": True, "verified": False, "reason": "fake_googlebot"},
        ):
            decision = offline_client().check(request)
        self.assertEqual(decision.action, "block")

    @mock.patch("blockbots.client.call_verify_bot", new=mock.Mock(return_value={"verified": False}))
    def test_client_ip_as_header_name(self):
        client = offline_client(client_ip="x-real-ip")
        request = build_request_from_url(
            "https://example.com/",
            headers={"user-agent": CHROME, "accept": "text/html", "x-real-ip": "203.0.113.9"},
        )
        decision = client.check(request)
        self.assertEqual(decision.ip, "203.0.113.9")
        self.assertEqual(decision.action, "challenge")

    def test_client_ip_as_callable_gets_the_raw_request(self):
        seen = []

        def from_request(raw):
            seen.append(raw)
            return raw.headers.get("cf-connecting-ip")

        client = offline_client(client_ip=from_request)
        request = build_request_from_url(
            "https://example.com/",
            headers={"user-agent": CHROME, "accept": "text/html", "cf-connecting-ip": "198.51.100.7"},
        )
        self.assertEqual(client.check(request).ip, "198.51.100.7")
        self.assertEqual(len(seen), 1)

    def test_client_ip_wins_over_socket_and_junk_falls_back(self):
        request = browser_request()

        self.assertEqual(offline_client(client_ip=lambda r: "198.51.100.7").check(request).ip, "198.51.100.7")
        # A callable returning nothing useful must not lose the address we had.
        self.assertEqual(offline_client(client_ip=lambda r: None).check(request).ip, "203.0.113.9")
        # Nor must one that raises -- it is logged, and the socket still answers.
        with self.assertLogs("blockbots", level="ERROR"):
            self.assertEqual(offline_client(client_ip=lambda r: 1 / 0).check(request).ip, "203.0.113.9")
        self.assertEqual(offline_client(client_ip="x-absent").check(request).ip, "203.0.113.9")

    def test_socket_preferred_over_any_header(self):
        # The socket is the one value a visitor cannot forge.
        decision = offline_client().check(
            Request(
                headers={
                    "host": "example.com",
                    "accept": "text/html",
                    "user-agent": CHROME,
                    "x-forwarded-for": "1.2.3.4",
                },
                remote_addr="203.0.113.9",
            )
        )
        self.assertEqual(decision.ip, "203.0.113.9")


class SelfTest(unittest.TestCase):
    def test_invisible_without_the_secret(self):
        off = offline_client()
        self.assertFalse(off.is_selftest_request(browser_request("/?bb-selftest=anything")))

        on = offline_client(selftest="a-long-secret")
        self.assertTrue(on.is_selftest_request(browser_request("/?bb-selftest=a-long-secret")))
        for query in ("bb-selftest=a-long-secre", "bb-selftest=wrong", "bb-selftest=", "other=1", ""):
            self.assertFalse(on.is_selftest_request(browser_request(f"/?{query}")), query)

    def test_report_prints_no_secrets(self):
        client = offline_client(selftest="a-long-secret")
        token = mint({"aud": "example.com", "ip": "203.0.113.9", "exp": future()})
        report = client.selftest(browser_request("/?bb-selftest=a-long-secret", cookie=f"__bbjwt={token}"))

        self.assertEqual(report.headers["Content-Type"], "text/plain; charset=UTF-8")
        self.assertNotIn("test-key", report.body)
        self.assertNotIn(token, report.body)
        for label in ("resolved client ip", "ip came from", "looks like a browser", "round trip", "aud claim"):
            self.assertIn(label, report.body)

    def test_report_names_an_unresolved_address(self):
        report = offline_client().selftest(
            build_request_from_url("https://example.com/", headers={"user-agent": CHROME})
        )
        self.assertRegex(report.body, r"resolved client ip\s+unknown")
        self.assertRegex(report.body, r"ip came from\s+unresolved")


class Hosting(unittest.TestCase):
    def test_platform_header_trusted_only_on_that_platform(self):
        request = build_request_from_url(
            "https://example.com/",
            headers={
                "user-agent": CHROME,
                "accept": "text/html",
                "x-vercel-forwarded-for": "1.1.1.1, 203.0.113.9",
            },
        )

        with mock.patch("blockbots.client.detect_host", return_value=None):
            # No socket, no platform: nothing here is trustworthy, so nothing is.
            self.assertEqual(offline_client().check(request).ip, "unknown")

        from blockbots.hosting import Host

        with mock.patch(
            "blockbots.client.detect_host",
            return_value=Host("vercel", "x-vercel-forwarded-for", "x-real-ip"),
        ):
            # Right to left, as everywhere else.
            self.assertEqual(offline_client().check(request).ip, "203.0.113.9")


class Normalisation(unittest.TestCase):
    def test_hosts_normalise_to_the_portal_spelling(self):
        self.assertEqual(normalize_host("WWW.Example.COM:8443"), "example.com")
        self.assertEqual(normalize_host("example.com"), "example.com")
        self.assertEqual(normalize_host(""), "")
        self.assertEqual(normalize_host(None), "")

    def test_url_builder_splits_path_and_query(self):
        request = build_request_from_url("https://example.com/pricing?x=1")
        self.assertEqual(request.path, "/pricing?x=1")
        self.assertEqual(request.path_only, "/pricing")
        self.assertEqual(request.query, "x=1")
        self.assertEqual(request.host, "example.com")
        self.assertTrue(request.secure)


if __name__ == "__main__":
    unittest.main(verbosity=2)
