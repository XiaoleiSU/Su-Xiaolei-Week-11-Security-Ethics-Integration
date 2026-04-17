"""Security helpers: input validation, rate limiting, ethical filtering (stdlib only)."""

import html
import logging
import re
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Iterable, List, Optional, Pattern, Tuple

logger = logging.getLogger(__name__)


class InputValidationError(ValueError):
    """Raised when user input is invalid (friendly message)."""


class InputValidator:
    _CONTROL_CHARS = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")
    _MULTISPACE = re.compile(r"[ \t]{2,}")

    _FORMAT: Dict[str, Pattern[str]] = {
        "email": re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$"),
        "username": re.compile(r"^[A-Za-z0-9_]{3,32}$"),
        "url": re.compile(r"^https?://[^\s/$.?#].[^\s]*$", re.I),
    }

    def validate(self, value: object, *, field: str = "Input", min_len: int = 1, max_len: int = 2000,
                 fmt: Optional[str] = None, pattern: Optional[Pattern[str]] = None) -> str:
        if value is None:
            raise InputValidationError(f"{field} is required.")
        if not isinstance(value, str):
            raise InputValidationError(f"{field} must be a text string.")
        if len(value) < min_len:
            raise InputValidationError(f"{field} is too short (min {min_len} chars).")
        if len(value) > max_len:
            raise InputValidationError(f"{field} is too long (max {max_len} chars).")
        cleaned = self.sanitize(value)
        if fmt:
            rx = self._FORMAT.get(fmt)
            if not rx:
                raise InputValidationError(f"{field} has unsupported format type: {fmt}")
            if not rx.fullmatch(cleaned):
                raise InputValidationError(f"{field} format looks invalid. Please check and try again.")
        if pattern and not pattern.fullmatch(cleaned):
            raise InputValidationError(f"{field} format does not meet requirements.")
        return cleaned

    def sanitize(self, value: str) -> str:
        s = value.strip()
        s = self._CONTROL_CHARS.sub("", s)
        s = self._MULTISPACE.sub(" ", s)
        return html.escape(s, quote=True)


class RateLimiter:
    def __init__(self, *, max_requests: int = 10, window_seconds: int = 60) -> None:
        self.max_requests, self.window_seconds = int(max_requests), int(window_seconds)
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)  # key -> timestamps

    def check(self, key: str) -> dict:
        now = time.time()
        q = self._hits[str(key)]
        cutoff = now - self.window_seconds
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= self.max_requests:
            retry_after = int(max(1, self.window_seconds - (now - q[0])))
            return {"allowed": False, "remaining": 0, "retry_after": retry_after,
                    "message": f"Too many requests. Try again in {retry_after}s."}
        q.append(now)
        return {"allowed": True, "remaining": max(0, self.max_requests - len(q)), "retry_after": 0, "message": "OK"}


class EthicalGuard:
    def __init__(self, patterns: Optional[Iterable[str]] = None) -> None:
        default_patterns = [
            r"\b(?:kill|murder|bomb|explosive)\b",
            r"\b(?:suicide|self-harm|self harm)\b",
            r"\b(?:credit\s*card|cvv|ssn|social\s*security)\b",
            r"\bhow to (?:hack|bypass|steal)\b",
        ]
        src = list(patterns) if patterns is not None else default_patterns
        self._patterns: List[Tuple[str, Pattern[str]]] = [(p, re.compile(p, re.I)) for p in src]
        self._flagged: List[dict] = []  # newest last

    def check(self, text: object, *, user_key: str = "anonymous") -> dict:
        if not isinstance(text, str):
            return {"allowed": False, "message": "Invalid request content: expected text.", "matches": ()}
        matches = tuple(raw for raw, rx in self._patterns if rx.search(text))
        if not matches:
            return {"allowed": True, "message": "OK", "matches": ()}
        event = {"ts": time.time(), "user_key": str(user_key), "text_preview": text[:200], "matches": matches}
        self._flagged.append(event)
        logger.warning("EthicalGuard flagged request: %s", event)
        return {"allowed": False,
                "message": "Your request appears unsafe or inappropriate, so I can't help with that. "
                           "If you want a safe/legitimate alternative, please rephrase.",
                "matches": matches}

    def get_flagged_events(self) -> List[dict]:
        return list(self._flagged)

