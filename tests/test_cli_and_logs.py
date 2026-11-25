import contextlib
import io
import logging
import unittest

from treasury.cli import build_parser, member_names, parse_args
from treasury.logging_utils import log_check, short


class CliTests(unittest.TestCase):
    def test_defaults(self):
        args = parse_args(build_parser("server"), [])
        self.assertEqual((args.name, args.t, args.n, args.weak), ("server", 3, 5, None))

    def test_other_values(self):
        args = parse_args(build_parser("M1"), ["--t", "2", "--n", "4", "--weak", "no-proof"])
        self.assertEqual((args.t, args.n, args.weak), (2, 4, "no-proof"))

    def test_rejects_bad_input(self):
        for argv in (["--weak", "typo"], ["--t", "6", "--n", "5"], ["--t", "0"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse_args(build_parser("M1"), argv)

    def test_member_names(self):
        self.assertEqual(member_names(3), ["M1", "M2", "M3"])


class LogTests(unittest.TestCase):
    def test_short(self):
        self.assertEqual(short(0x3F9A51C0ABCDEF), "3f9a51c0")
        self.assertEqual(short(b"\x01\x02\xff"), "0102ff")

    def test_log_check(self):
        logger = logging.getLogger("treasury.test")
        with self.assertLogs(logger) as logs:
            self.assertFalse(log_check(logger, "login M1", "g^z = R*X^e", False, R=0x3F9A51C0AA, e=5))
        self.assertIn("login M1: R=3f9a51c0 e=5 g^z = R*X^e: FAILED", logs.output[0])


if __name__ == "__main__":
    unittest.main()