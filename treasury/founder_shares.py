"""Task 2.1 (Person 1): the founder makes the Shamir shares of the vault key s.

Run (after "python -m treasury.founder certify"):
    python -m treasury.founder_shares
    python -m treasury.founder_shares --t 2 --n 4      (other t and n)

The founder picks a random s and a1 ... a(t-1) in Z_q (with secrets), so
f(x) = s + a1*x + ... + a(t-1)*x^(t-1) mod q, and writes s_i = f(i) to
runtime/data/M<i>/share.json: a file only member M_i reads.
s and the a_j are never written to any file and are erased at the end.

Members load their own share with:  load_share("M1")
"""
import json
import secrets
from pathlib import Path

from .cli import build_parser, member_names, parse_args
from .config import DATA_DIR, GROUP, Q, validate_group
from .logging_utils import get_logger
from .sharing import make_shares

FOUNDER = "founder"


def share_file(name: str) -> Path:
    """Private share file of member <name>: only that member reads it."""
    return DATA_DIR / name / "share.json"


def save_share(name: str, index: int, share: int, t: int, n: int) -> Path:
    path = share_file(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"group": GROUP, "name": name, "index": index, "t": t, "n": n,
            "share": format(share, "x")}
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def load_share(name: str) -> dict:
    """Member <name> reads its OWN share. Returns {"index": i, "share": s_i (int), "t", "n", ...}.
    Never call this for another member."""
    data = json.loads(share_file(name).read_text(encoding="utf-8"))
    data["share"] = int(data["share"], 16)
    return data


def main() -> None:
    args = parse_args(build_parser(FOUNDER))
    validate_group()
    log = get_logger(FOUNDER)
    t, n = args.t, args.n
    log.info("task 2.1 shares: group %s, t=%d, n=%d", GROUP, t, n)

    # 1. Random secret s and a1 ... a(t-1) in Z_q (inside make_shares), using secrets.
    s = secrets.randbelow(Q)
    coefficients, shares = make_shares(s, t, n, Q)
    log.info("picked random s and %d coefficients a1..a%d in Z_q (not logged: secret)", t - 1, t - 1)

    # 2. s_i = f(i) goes to a file only M_i reads. The share itself is never logged.
    for i, name in enumerate(member_names(n), start=1):
        path = save_share(name, i, shares[i - 1], t, n)
        log.info("share for %s (i=%d) written to %s", name, i, path)

    # (Task 2.2 adds the commitments C0..C(t-1) here, before s and a_j are erased.)

    # 3. Erase s and the a_j: they were never written to a file.
    del s, coefficients, shares
    log.info("s and a1..a%d erased: they exist in no file", t - 1)


if __name__ == "__main__":
    main()