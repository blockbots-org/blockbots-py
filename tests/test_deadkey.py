"""A dead or lapsed API key.

The bug these cover: only non-browser traffic reached the API, so on a site whose
visitors are all browsers a dead key was never discovered. Every visitor got a
verification page whose script then failed against the same dead key and never
reloaded -- a lapsed subscription took the site down for real people.
"""

from __future__ import annotations

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from blockbots import Blockbots, Request
from blockbots.api import is_key_problem

CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/129.0 Safari/537.36"
)
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

OK_ANSWER = {"status": True, "verified": False, "reason": "not_bot"}


def client(**options) -> Blockbots:
    defaults = {"key_check_ttl": 3600, "api_key": "dead-key", "api_url": "https://api.example/verify", "timeout": 0.05}
    defaults.update(options)
    return Blockbots(**defaults)


def browser() -> Request:
    return Request(
        path="/",
        headers={
            "host": "example.com",
            "accept": "text/html",
            "sec-fetch-dest": "document",
            "user-agent": CHROME,
        },
        remote_addr="203.0.113.9",
    )


def bot() -> Request:
    return Request(
        path="/",
        headers={"host": "example.com", "accept": "text/html", "user-agent": GOOGLEBOT},
        remote_addr="203.0.113.9",
    )


class WhichStatuses(unittest.TestCase):
    def test_statuses_that_mean_the_key_is_not_served(self):
        for status in (400, 401, 402, 403, 409, 410, 422, 451):
            self.assertTrue(is_key_problem(status), status)

    def test_statuses_that_say_nothing_about_the_key(self):
        for status in (404, 408, 429, 200, 301, 500, 502, 503):
            self.assertFalse(is_key_problem(status), status)


class DeadKey(unittest.TestCase):
    def test_browser_only_site_discovers_a_dead_key(self):
        bb = client()
        answer = {"status": False, "error": "unauthorized", "http_status": 401}

        with mock.patch("blockbots.client.call_verify_bot", return_value=answer) as called:
            with self.assertLogs("blockbots", level="ERROR") as logs:
                # Before the fix this was action 'challenge' with zero API calls, for
                # every visitor, forever.
                first = bb.check(browser())
            self.assertEqual(first.action, "allow")
            self.assertEqual(first.reason, "unauthorized")
            self.assertEqual(called.call_count, 1)

            # And the next visitor costs nothing: the service flag is already set.
            second = bb.check(browser())
            self.assertEqual(second.reason, "service_disabled")
            self.assertEqual(called.call_count, 1, "a dead key must not be retried per visitor")

        self.assertTrue(any("401" in line for line in logs.output))

    def test_lapsed_subscription_answering_402(self):
        bb = client()
        answer = {"status": False, "error": "unauthorized", "http_status": 402}
        with mock.patch("blockbots.client.call_verify_bot", return_value=answer):
            with self.assertLogs("blockbots", level="ERROR") as logs:
                decision = bb.check(browser())
        self.assertEqual(decision.reason, "unauthorized")
        self.assertTrue(any("402" in line for line in logs.output))

    def test_working_key_is_confirmed_once_not_per_visitor(self):
        bb = client()
        with mock.patch("blockbots.client.call_verify_bot", return_value=OK_ANSWER) as called:
            for i in range(5):
                self.assertEqual(bb.check(browser()).action, "challenge", i)
            self.assertEqual(called.call_count, 1, "one confirmation covers key_check_ttl")

    def test_confirmation_expires_so_a_key_dying_later_is_noticed(self):
        bb = client(key_check_ttl=-1)  # expired the moment it is written
        with mock.patch("blockbots.client.call_verify_bot", return_value=OK_ANSWER) as called:
            bb.check(browser())
            bb.check(browser())
            self.assertEqual(called.call_count, 2)

    def test_outage_allows_then_rechecks_policy_on_recovery(self):
        bb = client()
        with mock.patch("blockbots.client.call_verify_bot", side_effect=[
            {"error": "request_failed"}, {"action": "block", "verdict": "bot"}
        ]) as called:
            first = bb.check(browser())
            self.assertEqual((first.action, first.verdict, first.response), ("allow", "unknown", None))
            self.assertEqual(bb.check(browser()).action, "block")
            self.assertEqual(called.call_count, 2)

    def test_monitor_preserves_each_visitors_verdict(self):
        bb = client()
        with mock.patch("blockbots.client.call_verify_bot", side_effect=[
            {"action": "allow", "verdict": v} for v in ("bot", "human")
        ]):
            for expected in ("bot", "human"):
                decision = bb.check(browser())
                self.assertEqual((decision.action, decision.verdict), ("allow", expected))

    def test_bot_arriving_first_still_works(self):
        bb = client()
        answer = {"status": False, "error": "unauthorized", "http_status": 403}
        with mock.patch("blockbots.client.call_verify_bot", return_value=answer) as called:
            with self.assertLogs("blockbots", level="ERROR"):
                crawler = bb.check(bot())
            self.assertEqual(crawler.reason, "unauthorized")

            person = bb.check(browser())
            self.assertEqual(person.reason, "service_disabled")
            self.assertEqual(called.call_count, 1)

    def test_no_confirmation_on_excluded_or_non_navigation_requests(self):
        bb = client(exclude=["/healthz"])
        with mock.patch("blockbots.client.call_verify_bot") as called:
            bb.check(Request(path="/healthz", headers=browser().headers, remote_addr="203.0.113.9"))
            bb.check(
                Request(
                    method="POST", path="/", headers=browser().headers, remote_addr="203.0.113.9"
                )
            )
            called.assert_not_called()

    def test_broken_store_does_not_stop_the_challenge(self):
        class Broken:
            def get(self, key):
                raise RuntimeError("redis is down")

            def set(self, key, value, ttl):
                raise RuntimeError("redis is down")

        bb = client(store=Broken())
        with mock.patch("blockbots.client.call_verify_bot", return_value=OK_ANSWER):
            with self.assertLogs("blockbots", level="WARNING"):
                decision = bb.check(browser())
        self.assertEqual(decision.action, "challenge")

    def test_the_key_state_entry_is_shared_with_the_other_clients(self):
        # bb2_bot_ + fnv1a64("__keyok|"), the same subject the PHP and Node clients
        # use, so one Redis serving a mixed estate confirms the key once.
        from blockbots.cache import cache_key

        self.assertEqual(
            cache_key("__keyok", None, per_agent=False),
            "bb2_bot_" + __import__("blockbots.cache", fromlist=["fnv1a64"]).fnv1a64("__keyok|"),
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
