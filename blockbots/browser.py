"""Is this a browser, and is this a navigation?

Ported from the PHP and Node clients; the three must agree, so the patterns here are
the same patterns.
"""

from __future__ import annotations

import re
from typing import Mapping

# Self-identification wins over everything below. Crawlers that bother to look like a
# browser still name themselves, and most add a contact URL.
_BOT_MARKER = re.compile(
    r"(bot|crawl|spider|slurp|scrap|fetch|monitor|scanner|preview|\+https?://)",
    re.IGNORECASE,
)

# A browser names an engine or product. A bare "Mozilla/5.0" is nobody's real browser.
_ENGINE = re.compile(
    r"\b(Chrome|CriOS|Chromium|Firefox|FxiOS|Safari|Edge|Edg|EdgA|EdgiOS|OPR|Opera"
    r"|SamsungBrowser|YaBrowser|UCBrowser|MiuiBrowser|HuaweiBrowser|Trident|Gecko)/",
    re.IGNORECASE,
)


def looks_like_browser(user_agent: str | None) -> bool:
    """Does this User-Agent belong to an ordinary browser?

    The question is inverted on purpose: the set of real browsers is small,
    slow-moving and easy to recognise, while the set of crawlers is unbounded and
    needs constant upkeep. Everything that fails this test is merely routed to the
    verify-bot API -- it is not a verdict, so a miss costs one API call and nothing
    more (the API answers "not_bot" and the request carries on).

    Self-identified crawlers must fail even when they carry browser tokens: Googlebot
    sends "...(KHTML, like Gecko); compatible; Googlebot/2.1; ...) Safari/537.36", and
    treating it as a browser would hand it the interstitial instead of the content,
    dropping the site out of the index. Hence the bot-marker check runs first.
    """
    ua = user_agent or ""

    # No UA at all: every browser sends one.
    if not ua:
        return False

    if _BOT_MARKER.search(ua):
        return False

    # Mainstream browsers have opened their UA with this for twenty years; curl, wget,
    # python-requests, Go-http-client and friends do not.
    if not ua.startswith("Mozilla/"):
        return False

    return bool(_ENGINE.search(ua))


def is_navigation(headers: Mapping[str, str]) -> bool:
    """A top-level navigation the browser can replace with an interstitial and reload,
    as opposed to fetch/XHR, a subresource or an embedded frame.
    """
    # Sent by every current browser; authoritative when present.
    dest = headers.get("sec-fetch-dest", "")
    if dest:
        return dest == "document"

    # Older clients: fall back to the AJAX hints.
    if (headers.get("x-requested-with") or "").lower() == "xmlhttprequest":
        return False

    accept = headers.get("accept", "")
    return accept == "" or "text/html" in accept


def normalize_host(host: str | None) -> str:
    """Host in the spelling the portal stores: lower case, no port, no leading "www.".

    Applied to both sides of the audience check, because the two arrive by different
    routes -- one from the browser's Origin header, one from this server's Host -- and
    they disagree on exactly these details.
    """
    value = (host or "").strip().lower()
    if ":" in value:
        value = value.split(":", 1)[0]
    if value.startswith("www."):
        value = value[4:]
    return value
