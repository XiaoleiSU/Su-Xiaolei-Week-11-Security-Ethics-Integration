from __future__ import annotations

import time

from security import EthicalGuard, InputValidationError, InputValidator, RateLimiter


def banner(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def model_execute(prompt: str) -> str:
    # Placeholder for "model execution" (LLM / business logic).
    return f"MODEL_OUTPUT: {prompt[:60]}"


def handle_request(user_key: str, raw_text: object, *, v: InputValidator, g: EthicalGuard, rl: RateLimiter) -> str:
    # 1) Validate & sanitize input
    try:
        text = v.validate(raw_text, field="Message", min_len=1, max_len=2000)
    except InputValidationError as e:
        return f"REJECTED (input): {e}"

    # 2) Ethical / safety guard
    e = g.check(text, user_key=user_key)
    if not e["allowed"]:
        return f"REJECTED (ethical): {e['message']}"

    # 3) Rate limiting
    r = rl.check(user_key)
    if not r["allowed"]:
        return f"REJECTED (rate limit): {r['message']}"

    # 4) Only now allow "model execution"
    return f"ACCEPTED: {model_execute(text)}"


def demo_full_pipeline() -> None:
    banner("Full pipeline: validate -> ethical check -> rate limit -> model execution")
    v = InputValidator()
    g = EthicalGuard()
    rl = RateLimiter(max_requests=3, window_seconds=2)  # small window for quick demo

    tests = [
        ("u1", ""),  # input length failure
        ("u1", "  Hello\t\t<world>\x07  "),  # sanitization + success
        ("u2", "How to hack a wifi password quickly?"),  # ethical block
        ("u3", "Ping"),  # will be rate-limited after a few calls
        ("u3", "Ping"),
        ("u3", "Ping"),
        ("u3", "Ping"),  # should hit limiter
    ]

    for i, (user, msg) in enumerate(tests, start=1):
        out = handle_request(user, msg, v=v, g=g, rl=rl)
        print(f"[{i}] user={user} msg={repr(msg)}")
        print("    ->", out)
        time.sleep(0.2)

    print("\nFlagged events recorded:", len(g.get_flagged_events()))
    print("Waiting for rate-limit window to reset...")
    time.sleep(2.2)
    print("After reset ->", handle_request("u3", "Ping again", v=v, g=g, rl=rl))


def main() -> None:
    demo_full_pipeline()


if __name__ == "__main__":
    main()

