# Security Module Documentation

Minimal, stdlib-only security helpers in `security.py`, demonstrated by `demo.py`.
Core controls: **input validation**, **ethical/safety filtering**, **rate limiting**.

## 1) Short system overview

### Problem
- Untrusted input (malformed/oversized, injection-ish content)
- Unsafe/inappropriate requests
- Abuse via rapid repeated requests (DoS / brute force)

### Workflow (typical request path)
Validate & sanitize → ethical/safety check → rate limit → allow execution.

### Key components
- **`InputValidator`**: length/format checks + sanitization; raises `InputValidationError`.
- **`EthicalGuard`**: blocks disallowed patterns; records flagged events.
- **`RateLimiter`**: per-key sliding window (default 10/min); returns `allowed/retry_after`.

## 2) Threat model
- **Assets**: availability, safe outputs, basic auditability of flagged requests
- **Threats**: malformed/oversized inputs, HTML injection in rendered contexts, prompt misuse, request flooding
- **Entry points**: any user text field; any callable endpoint/function

## 3) Security measures implemented
- **InputValidator**: length limits, `fmt`/custom regex, removes control chars, collapses whitespace, HTML-escapes output
- **EthicalGuard**: regex-based blocking, returns user-friendly refusal, logs + stores flagged event previews
- **RateLimiter**: per-key sliding window (default 10/min), returns `retry_after` on block

## 4) How to use the security module

### Files
- `security.py` (module), `demo.py` (pipeline demo), `test_security.py` (unittest)

### Example (request pipeline)

```python
from security import EthicalGuard, InputValidator, RateLimiter, InputValidationError

validator = InputValidator()
guard = EthicalGuard()
limiter = RateLimiter(max_requests=10, window_seconds=60)

def handle_request(user_key: str, raw_text: str) -> str:
    try:
        text = validator.validate(raw_text, field="Message", min_len=1, max_len=2000)
    except InputValidationError as e:
        return f"Bad input: {e}"
    e = guard.check(text, user_key=user_key)
    if not e["allowed"]:
        return e["message"]
    r = limiter.check(user_key)
    if not r["allowed"]:
        return r["message"]
    return f"Accepted: {text}"
```

Run demo: `python demo.py`  
Run tests: `python -m unittest -v`

## 5) Limitations

- Regex checks are coarse (false positives/negatives).
- In-memory state only (resets on restart; not distributed).
- HTML escaping helps only for HTML contexts (other sinks need their own safe handling).
- Assumes a trustworthy `user_key` (auth is out of scope).

