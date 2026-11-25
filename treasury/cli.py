"""Command-line options shared by every program (founder, server, members, mallory)."""
import argparse

from .config import DEFAULT_N, DEFAULT_T, HOST, SERVER_PORT, WEAKNESS_NAMES


def build_parser(default_name: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", default=default_name)
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--weak", choices=sorted(WEAKNESS_NAMES), default=None,
                        help="switch on one deliberate weakness; leave it out for the secure version")
    parser.add_argument("--t", type=int, default=DEFAULT_T, help="threshold t (default 3)")
    parser.add_argument("--n", type=int, default=DEFAULT_N, help="number of members n (default 5)")
    return parser


def parse_args(parser: argparse.ArgumentParser, argv=None) -> argparse.Namespace:
    args = parser.parse_args(argv)
    if not 1 <= args.t <= args.n:
        parser.error(f"need 1 <= t <= n, got t={args.t} n={args.n}")
    return args


def member_names(n: int) -> list:
    """Member names for n members: M1 ... Mn."""
    return [f"M{i}" for i in range(1, n + 1)]