"""Django middleware.

::

    # settings.py
    MIDDLEWARE = [
        "blockbots.django_middleware.BlockbotsMiddleware",   # first
        "django.middleware.security.SecurityMiddleware",
        ...
    ]

    BLOCKBOTS = {
        "api_key": "...",
        "exclude": ["/admin", "/healthz"],
    }

Put it first. Django runs middleware top-down on the way in, so anything above it
answers before the check does.

Named ``django_middleware`` rather than ``django`` so importing it cannot shadow
Django itself.
"""

from __future__ import annotations

import logging

from .client import Blockbots, Request

logger = logging.getLogger("blockbots")


def request_from_django(request) -> Request:
    """A :class:`Request` from a Django ``HttpRequest``.

    Django normalises headers onto ``request.headers``, a case-insensitive mapping,
    which saves unpicking ``META``.
    """
    headers = {str(key).lower(): value for key, value in request.headers.items()}

    path = request.path
    query = request.META.get("QUERY_STRING", "")
    if query:
        path = f"{path}?{query}"

    return Request(
        method=request.method or "GET",
        path=path,
        headers=headers,
        remote_addr=request.META.get("REMOTE_ADDR", "") or "",
        secure=request.is_secure(),
        raw=request,
    )


class BlockbotsMiddleware:
    """Django-style middleware; reads its options from ``settings.BLOCKBOTS``."""

    def __init__(self, get_response):
        from django.conf import settings

        self.get_response = get_response
        options = dict(getattr(settings, "BLOCKBOTS", {}) or {})
        self.client = Blockbots(**options)

    def __call__(self, request):
        from django.http import HttpResponse

        try:
            normalised = request_from_django(request)

            if self.client.is_selftest_request(normalised):
                return _to_django(self.client.selftest(normalised), HttpResponse)

            decision = self.client.check(normalised)
            # So a view can read it without redoing the work.
            request.blockbots = decision

            if not decision.allow and decision.response is not None:
                return _to_django(decision.response, HttpResponse)
        except Exception:
            # Fail open: a crash in bot protection must not be an outage for the site.
            logger.exception("Blockbots: internal error, request allowed through")

        return self.get_response(request)


def _to_django(response, HttpResponse):
    django_response = HttpResponse(
        response.body,
        status=response.status,
        content_type=response.headers.get("Content-Type", "text/html; charset=UTF-8"),
    )
    for key, value in response.headers.items():
        if key.lower() == "content-type":
            continue
        django_response[key] = value
    return django_response
