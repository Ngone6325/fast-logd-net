"""Lightweight zero-buffer SSE event counter and WebSocket lifecycle audit helpers."""

from __future__ import annotations

import time
from typing import Any, Optional

# Normal WebSocket close codes per RFC 6455.
_NORMAL_WS_CLOSE_CODES: frozenset[int] = frozenset({1000, 1001, 1005})
_SERVER_WS_ERROR_CODES: frozenset[int] = frozenset({1011, 1012, 1013, 1014})


class SSECounter:
    """Zero-buffer Server-Sent Events (`text/event-stream`) counter with TTFB tracking.

    Detects event delimiters (`\\n\\n`, `\\r\\n\\r\\n`, `\\r\\r`) accurately across arbitrary
    chunk boundaries while storing at most 1 byte of trailing line-ending state.
    """

    __slots__ = ("_start", "_state", "events", "bytes_sent", "ttfb_ms", "has_data")

    # `_state`:
    #   0 = normal
    #   1 = saw '\r'
    #   2 = saw '\n'
    #   3 = saw '\r\n'
    def __init__(self, start_perf: float) -> None:
        self._start = start_perf
        self._state = 0
        self.events = 0
        self.bytes_sent = 0
        self.ttfb_ms: Optional[float] = None
        self.has_data = False

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        if self.ttfb_ms is None:
            self.ttfb_ms = round((time.perf_counter() - self._start) * 1000.0, 3)
        self.bytes_sent += len(chunk)
        state = self._state
        events = self.events
        has_data = self.has_data

        for b in chunk:
            if b == 13:  # '\r'
                if state in (1, 2, 3):
                    if has_data:
                        events += 1
                        has_data = False
                    state = 0
                else:
                    state = 1
            elif b == 10:  # '\n'
                if state == 1:
                    state = 3
                elif state in (2, 3):
                    if has_data:
                        events += 1
                        has_data = False
                    state = 0
                else:
                    state = 2
            else:
                has_data = True
                state = 0

        self._state = state
        self.events = events
        self.has_data = has_data

    def apply_fields(self, fields: dict[str, Any], *, incomplete: bool = False) -> None:
        fields["sse"] = True
        fields["sse_events"] = self.events
        fields["sse_bytes"] = self.bytes_sent
        if self.ttfb_ms is not None:
            fields["ttfb_ms"] = self.ttfb_ms
        if incomplete:
            fields["sse_disconnected"] = True


def classify_ws_level(
    close_code: Optional[int],
    exc: Optional[BaseException] = None,
    exc_text: Optional[str] = None,
) -> tuple[int, str]:
    """Return `(levelno, levelname)` for a closed or failed WebSocket session."""
    if exc is not None or exc_text is not None:
        return (40, "ERROR")
    if close_code is None:
        return (20, "INFO")
    if close_code in _SERVER_WS_ERROR_CODES:
        return (40, "ERROR")
    if close_code not in _NORMAL_WS_CLOSE_CODES:
        return (30, "WARNING")
    return (20, "INFO")


def ws_msg_size(data: Any) -> int:
    if data is None:
        return 0
    if isinstance(data, str):
        return len(data.encode("utf-8", errors="replace"))
    if isinstance(data, (bytes, bytearray, memoryview)):
        return len(data)
    return 0
