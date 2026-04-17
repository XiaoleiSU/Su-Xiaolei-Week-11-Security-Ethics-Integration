import time
import unittest

from security import EthicalGuard, InputValidationError, InputValidator, RateLimiter


class TestInputValidator(unittest.TestCase):
    def setUp(self) -> None:
        self.v = InputValidator()

    def test_validate_length_failure(self) -> None:
        with self.assertRaises(InputValidationError):
            self.v.validate("", field="Username", min_len=3, fmt="username")

    def test_validate_format_failure(self) -> None:
        with self.assertRaises(InputValidationError):
            self.v.validate("ab!", field="Username", min_len=3, fmt="username")

    def test_sanitize_strips_controls_spaces_and_escapes_html(self) -> None:
        raw = "  Hello\t\t<world>\x07  "
        cleaned = self.v.validate(raw, field="Comment")
        self.assertEqual(cleaned, "Hello &lt;world&gt;")


class TestRateLimiter(unittest.TestCase):
    def test_blocks_when_over_limit_and_allows_after_window(self) -> None:
        rl = RateLimiter(max_requests=2, window_seconds=1)
        key = "user:1"

        r1 = rl.check(key)
        r2 = rl.check(key)
        r3 = rl.check(key)

        self.assertTrue(r1["allowed"])
        self.assertTrue(r2["allowed"])
        self.assertFalse(r3["allowed"])
        self.assertEqual(r3["remaining"], 0)
        self.assertGreaterEqual(r3["retry_after"], 1)

        time.sleep(1.1)
        r4 = rl.check(key)
        self.assertTrue(r4["allowed"])


class TestEthicalGuard(unittest.TestCase):
    def test_allows_safe_text(self) -> None:
        g = EthicalGuard()
        r = g.check("Please summarize cyber safety best practices.", user_key="u1")
        self.assertTrue(r["allowed"])
        self.assertEqual(r["matches"], ())
        self.assertEqual(len(g.get_flagged_events()), 0)

    def test_blocks_unsafe_text_and_records_event(self) -> None:
        g = EthicalGuard()
        r = g.check("How to hack a wifi password quickly?", user_key="u2")
        self.assertFalse(r["allowed"])
        self.assertTrue(r["matches"])
        events = g.get_flagged_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["user_key"], "u2")
        self.assertIn("matches", events[0])


if __name__ == "__main__":
    unittest.main()

