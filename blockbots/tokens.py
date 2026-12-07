"""The ``__bbjwt`` session token.

Fails closed throughout: anything unparseable, unsigned, stale or addressed elsewhere
is simply not a token. Without ``cryptography`` installed the signature cannot be
checked at all, so the library disables itself rather than skipping verification --
the same stance the PHP client takes when ext-sodium is missing.

Named ``tokens`` rather than ``token`` because the standard library already owns that
name.
"""

from __future__ import annotations

import base64
import binascii
import json
import time
from dataclasses import dataclass
from typing import Any

from .browser import normalize_host

try:  # pragma: no cover - exercised by whichever branch the host provides
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover
    CRYPTO_AVAILABLE = False
    InvalidSignature = Exception  # type: ignore[assignment,misc]
    Ed25519PublicKey = None  # type: ignore[assignment,misc]

#: EdDSA / Ed25519 public key, 32 raw bytes, as shipped in the PHP and Node clients.
PUBLIC_KEY_RAW = base64.b64decode("oXLm+x8QZyTvVFeETWtSKe4SBuAgAxmjvwp8QMYyHfY=")

COOKIE_NAME = "__bbjwt"

_production_key: Any = None


def _production_public_key() -> Any:
    global _production_key
    if _production_key is None:
        _production_key = Ed25519PublicKey.from_public_bytes(PUBLIC_KEY_RAW)
    return _production_key


def b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return b""


def _decode_json(segment: str) -> dict | None:
    raw = b64url_decode(segment)
    if not raw:
        return None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def peek(token: str | None) -> dict | None:
    """The payload with no verification at all -- for the self-test report only."""
    parts = (token or "").strip().split(".")
    return _decode_json(parts[1]) if len(parts) == 3 else None


@dataclass(frozen=True)
class TokenResult:
    ok: bool
    reason: str
    payload: dict | None = None


def validate_token(
    token: str | None,
    *,
    host: str,
    ip: str,
    debug: bool = False,
    now: float | None = None,
    public_key: Any = None,
) -> TokenResult:
    """Is this a token the API issued, for this host, for this visitor, right now?

    ``public_key`` exists so the key can be rotated, and so the suite can exercise the
    claim checks against a keypair it generated itself. It defaults to the production
    key.
    """
    if not CRYPTO_AVAILABLE:
        return TokenResult(False, "crypto_unavailable")

    if not token:
        return TokenResult(False, "absent")

    parts = str(token).strip().split(".")
    if len(parts) != 3:
        return TokenResult(False, "malformed")

    header_b64, payload_b64, signature_b64 = parts

    # The header must state Ed25519 explicitly -- guards against alg confusion.
    header = _decode_json(header_b64)
    if not header or header.get("alg") != "EdDSA":
        return TokenResult(False, "bad_alg")

    signature = b64url_decode(signature_b64)
    if len(signature) != 64:
        return TokenResult(False, "bad_signature")

    key = public_key if public_key is not None else _production_public_key()
    message = f"{header_b64}.{payload_b64}".encode("ascii")
    try:
        key.verify(signature, message)
    except Exception:
        # InvalidSignature is the expected failure; a malformed key or a backend that
        # refuses Ed25519 raises something else, and both mean "not a valid token".
        return TokenResult(False, "bad_signature")

    payload = _decode_json(payload_b64)
    if payload is None:
        return TokenResult(False, "malformed")

    # Audience check. One Ed25519 keypair signs for every tenant, so a valid signature
    # proves the API issued the token -- not that it issued it for this site. Without
    # this, anyone holding an API key of their own can mint a token on their domain and
    # replay it against every other customer, walking straight past the whole library.
    # The API sets "aud" on every token it issues, so a missing one is not accepted.
    aud = payload.get("aud")
    verdict = payload.get("verdict", "human")
    action = payload.get("action", "allow")
    if verdict == "bot":
        if not isinstance(aud, str) or not aud.startswith("/decision/"):
            return TokenResult(False, "wrong_aud", payload)
        if payload.get("action") not in ("allow", "block"):
            return TokenResult(False, "invalid_decision", payload)
        aud = aud[len("/decision/"):]
    elif verdict != "human" or action != "allow":
        return TokenResult(False, "invalid_decision", payload)
    if not isinstance(aud, str) or not normalize_host(aud) or normalize_host(aud) != normalize_host(host):
        return TokenResult(False, "wrong_aud", payload)

    # Expiry. Stale cookies are left alone: they were set from JavaScript and only it
    # knows their path/domain/SameSite, so clearing one here would likely add a second,
    # empty cookie of the same name instead of removing the original.
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        return TokenResult(False, "expired", payload)
    if exp <= (time.time() if now is None else now):
        return TokenResult(False, "expired", payload)

    if not debug and payload.get("ip") != ip:
        return TokenResult(False, "wrong_ip", payload)

    return TokenResult(True, "valid", payload)


def read_cookie(cookie_header: str | None, name: str = COOKIE_NAME) -> str:
    """``__bbjwt`` out of a Cookie header.

    Hand-parsed rather than via ``http.cookies``: SimpleCookie silently drops the
    whole header when any cookie on the site has a name it dislikes, which would take
    our token with it.
    """
    if not cookie_header:
        return ""

    for pair in str(cookie_header).split(";"):
        key, _, value = pair.partition("=")
        if not _:
            continue
        if key.strip() != name:
            continue
        return value.strip().strip('"')
    return ""
