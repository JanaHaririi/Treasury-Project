"""Tasks 2.1 and 2.2 (Person 1): the founder makes the shares and the signed commitments.

Run (after "python -m treasury.founder certify"):
    python -m treasury.founder_shares
    python -m treasury.founder_shares --t 2 --n 4      (other t and n)

2.1: the founder picks a random s and a1 ... a(t-1) in Z_q (with secrets), so
     f(x) = s + a1*x + ... + a(t-1)*x^(t-1) mod q, and writes s_i = f(i) to
     runtime/data/M<i>/share.json: a file only member M_i reads.
2.2: in the same run, before s and the a_j are erased, it computes C0 = g^s and
     Cj = g^aj, signs them and writes runtime/data/public/commitments.json.
     h = C0 is the vault's public key; h_i = C0 * C1^i * C2^(i^2) ... mod p.
s and the a_j are never written to any file and are erased at the end.

Members load their own share with:  load_share("M1")
"""
import json
import secrets
from pathlib import Path

from .cli import build_parser, member_names, parse_args
from .commitments import make_commitments, vault_public_key, verification_key
from .config import DATA_DIR, G, GROUP, P, Q, validate_group
from .keys import load_private_key, private_key_file
from .logging_utils import get_logger
from .sharing import make_shares
from .signed_commitments import save_signed_commitments, sign_commitments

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


def short(value: int) -> str:
    return format(value, "x")[:8]


def main() -> None:
    args = parse_args(build_parser(FOUNDER))
    validate_group()
    log = get_logger(FOUNDER)
    t, n = args.t, args.n
    log.info("tasks 2.1 + 2.2: group %s, t=%d, n=%d", GROUP, t, n)

    path = private_key_file(FOUNDER)
    if not path.exists():
        log.error("no founder key yet. First run: python -m treasury.founder certify")
        raise SystemExit(1)
    founder_key = load_private_key(path)

    # 2.1 (1): random secret s and a1 ... a(t-1) in Z_q (inside make_shares), using secrets.
    s = secrets.randbelow(Q)
    coefficients, shares = make_shares(s, t, n, Q)
    log.info("picked random s and %d coefficients a1..a%d in Z_q (not logged: secret)", t - 1, t - 1)

    # 2.1 (2): s_i = f(i) goes to a file only M_i reads. The share itself is never logged.
    for i, name in enumerate(member_names(n), start=1):
        path = save_share(name, i, shares[i - 1], t, n)
        log.info("share for %s (i=%d) written to %s", name, i, path)

    # 2.2: commitments C0 = g^s, Cj = g^aj, signed by the founder.
    commitments = make_commitments(coefficients, P, G)
    for j, C in enumerate(commitments):
        log.info("commitment C%d = g^%s = %s", j, "s" if j == 0 else f"a{j}", short(C))
    signed = sign_commitments(founder_key, commitments, t, n)
    path = save_signed_commitments(signed)
    log.info("commitments signed by the founder (sig=%s), written to %s", signed["sig"][:8], path)
    log.info("vault public key h = C0 = %s", short(vault_public_key(commitments)))
    for i, name in enumerate(member_names(n), start=1):
        log.info("verification key h%d (%s) = %s", i, name, short(verification_key(commitments, i, P, Q)))

    # Erase s and the a_j: they were never written to a file.
    del s, coefficients, shares
    log.info("s and a1..a%d erased: they exist in no file", t - 1)


if __name__ == "__main__":
    main()