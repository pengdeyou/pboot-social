"""**state 存储** ✓（J03/J04/J18 ✓ —— 一次性 ✓ —— 带过期 ✓）。"""

from __future__ import annotations

import time
from typing import Dict

from .rules import CODE_INVALID_STATE, CODE_OK, CODE_STATE_EXPIRED, STATE_TTL_SECONDS


class StateStore:
    """**state 存储** ✓。"""

    def __init__(self, ttl_seconds: int = 0) -> None:
        self._entries: Dict[str, int] = {}
        self._ttl = ttl_seconds if ttl_seconds != 0 else STATE_TTL_SECONDS

    def put(self, state: str) -> None:
        """写入 **state** ✓。"""
        self._entries[state] = int(time.time()) + self._ttl

    def verify(self, state: str) -> str:
        """校验 **state** ✓（**一次性** ✓ —— 过期即拒 ✓）。"""
        deadline = self._entries.pop(state, None)
        if deadline is None:
            return CODE_INVALID_STATE
        if int(time.time()) > deadline:
            return CODE_STATE_EXPIRED
        return CODE_OK
