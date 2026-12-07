"""Server-side Blockbots client for Python.

Two ways in:

    # The gate -- wrap your app and it decides and answers on its own
    from blockbots.wsgi import BlockbotsMiddleware
    app.wsgi_app = BlockbotsMiddleware(app.wsgi_app, api_key="...")

    # Or get the verdict and act on it yourself
    from blockbots import Blockbots
    bb = Blockbots(api_key="...")
    decision = bb.check(request)

The decision logic is shared with the PHP and Node clients; a fix in one belongs in
all three.
"""

from __future__ import annotations

from .browser import is_navigation, looks_like_browser, normalize_host
from .cache import MemoryStore, Store, cache_key, fnv1a64
from .client import (
    DEFAULT_API_URL,
    DEFAULT_SDK_URL,
    Blockbots,
    Decision,
    Request,
    build_request_from_url,
)
from .hosting import Host, detect_host
from .ip import UNKNOWN, get_ip, is_trusted_proxy, normalize_ip, valid_ip
from .pages import Response
from .tokens import CRYPTO_AVAILABLE, TokenResult, read_cookie, validate_token

__version__ = "1.1.0"

__all__ = [
    "Blockbots",
    "Decision",
    "Request",
    "Response",
    "MemoryStore",
    "Store",
    "Host",
    "TokenResult",
    "build_request_from_url",
    "cache_key",
    "fnv1a64",
    "detect_host",
    "get_ip",
    "is_navigation",
    "is_trusted_proxy",
    "looks_like_browser",
    "normalize_host",
    "normalize_ip",
    "read_cookie",
    "valid_ip",
    "validate_token",
    "CRYPTO_AVAILABLE",
    "DEFAULT_API_URL",
    "DEFAULT_SDK_URL",
    "UNKNOWN",
    "__version__",
]
