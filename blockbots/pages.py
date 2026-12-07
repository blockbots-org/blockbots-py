"""The two pages this library can serve, and the headers they must carry."""

from __future__ import annotations

from dataclasses import dataclass, field
from html import escape


@dataclass(frozen=True)
class Response:
    """What to send. Deliberately framework-neutral: a status, headers, a body."""

    status: int
    headers: dict = field(default_factory=dict)
    body: str = ""


def _no_store_headers() -> dict:
    """Shared by both pages.

    They are served under the site's own URL, so a shared cache -- CDN, Varnish,
    nginx proxy_cache, a corporate proxy -- could store one there and hand it to
    everyone, replacing the site until the entry expires.
    """
    return {
        "Content-Type": "text/html; charset=UTF-8",
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "Pragma": "no-cache",
        # The page stands in for the site's own content, so it must never be indexed
        # in its place. Sent as a header as well as a meta tag: a crawler that only
        # reads headers never sees the markup.
        "X-Robots-Tag": "noindex, nofollow",
    }


def verification_page(
    *,
    api_key: str,
    sdk_url: str,
    retries: int = 1,
    delay: int = 1000,
    challenge_status: int = 200,
) -> Response:
    # Only the two statuses this page is meant to carry. A typo in a site's config
    # must not put an arbitrary code on the wire.
    #
    # 503 tells a crawler the content is temporarily unavailable, so the URL keeps its
    # place in the index and a recrawl is scheduled, where a lasting noindex on 200
    # eventually drops it. Not the default: some proxies and CDNs replace a 5xx body
    # with their own error page, and then the verification script never runs.
    status = 503 if int(challenge_status) == 503 else 200

    headers = _no_store_headers()
    if status == 503:
        headers["Retry-After"] = "30"

    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="robots" content="noindex, nofollow">
    <title>Site Verification</title>
</head>
<body>
<div id="app" class="main-wrapper" role="main"></div>
<script type="module">
    import {{ BlockBots }} from "{escape(sdk_url, quote=True)}";

    const bb = new BlockBots({{
        apiKey: "{escape(api_key, quote=True)}",
        retries: {int(retries)},
        delay: {int(delay)},
        withJwt: "decision",
        ui: true,
    }});

    bb.onVerified(() => {{
        window.location.reload();
    }});

    bb.onBlocked((reason) => {{
        console.log("Blocked:", reason);
    }});

    bb.onError((error) => {{
        console.error("BlockBots Error:", error);
    }});

    await bb.verify();
</script>
</body>
</html>"""

    return Response(status=status, headers=headers, body=body)


def block_page(*, sdk_url: str) -> Response:
    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Access Denied</title>
</head>
<body>
<div id="app" class="main-wrapper" role="main"></div>
<script type="module">
    import {{ BlockBots }} from "{escape(sdk_url, quote=True)}";

    BlockBots.setLoaderBlocked();
</script>
</body>
</html>"""

    # Never cache a per-visitor verdict under the site's URL: a stored 403 would be
    # replayed to people who were never blocked.
    return Response(status=403, headers=_no_store_headers(), body=body)
