"""Verdict cache.

The default is a bounded in-process dict, which is enough for one worker. Note that
Python servers usually run several -- gunicorn and uvicorn fork workers, and each gets
its own copy, so a verdict is learned once per worker rather than once per site. That
costs a few extra API calls and nothing else; pass ``store`` to share them.

The key keeps the ``bb2_bot_`` prefix and fnv1a64 digest of the PHP and Node clients,
so one Redis can serve a mixed estate.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Protocol, runtime_checkable

_FNV_OFFSET = 0xCBF29CE484222325
_FNV_PRIME = 0x100000001B3
_MASK64 = 0xFFFFFFFFFFFFFFFF


def fnv1a64(value: str) -> str:
    """fnv1a64 over the UTF-8 bytes, 16 hex characters.

    The same digest PHP's ``hash('fnv1a64', ...)`` produces. Resistance to a crafted
    collision is not needed: the value is pinned to the caller's own socket address,
    so there is no foreign entry to aim at.
    """
    digest = _FNV_OFFSET
    for byte in value.encode("utf-8"):
        digest ^= byte
        digest = (digest * _FNV_PRIME) & _MASK64
    return format(digest, "016x")


def cache_key(ip: str, user_agent: str | None, per_agent: bool = True) -> str:
    """Identifier for one verdict.

    A verdict depends on IP *and* user agent -- that is what gets sent to the API --
    so both go in. Keyed on IP alone, one verdict leaked onto every other client
    behind the same address: a verified crawler whitelisted every bot on a shared NAT,
    and an impostor got the real crawler blocked.
    """
    agent = (user_agent or "") if per_agent else ""
    return "bb2_bot_" + fnv1a64(f"{ip}|{agent}")


@runtime_checkable
class Store(Protocol):
    """The smallest interface a Redis client satisfies with a two-line adapter."""

    def get(self, key: str) -> str | None: ...

    def set(self, key: str, value: str, ttl: int) -> None: ...


class MemoryStore:
    """Dict with expiry, bounded so a flood of distinct (ip, ua) pairs cannot grow it
    forever, and locked because WSGI servers serve requests on threads.
    """

    def __init__(self, max_entries: int = 10_000) -> None:
        self.max_entries = max_entries
        self._entries: "OrderedDict[str, tuple[str, float]]" = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: str) -> str | None:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            value, expires = entry
            if expires <= time.time():
                del self._entries[key]
                return None
            self._entries.move_to_end(key)
            return value

    def set(self, key: str, value: str, ttl: int) -> None:
        with self._lock:
            self._entries[key] = (value, time.time() + ttl)
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)
