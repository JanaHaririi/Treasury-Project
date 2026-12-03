"""Milestone 2 verifiable decryption shares. A5 is mandatory."""

def make_decryption_share(share: int, member_index: int, c1: int, *args, **kwargs):
    """TODO: d_i=c1^s_i and a Chaum-Pedersen equality-of-discrete-logs proof."""
    raise NotImplementedError


def verify_decryption_share(*args, **kwargs) -> bool:
    """TODO: verify both proof equations before accepting d_i.

    Mandatory A5 comparison: --weak no-proof must skip this verification;
    secure mode must reject an invalid/missing proof and continue with valid
    participants if at least t valid shares remain.
    """
    raise NotImplementedError


# ---------------------------------------------------------------------------
# Task 2.7 (P2): combine t accepted decryption shares
# ---------------------------------------------------------------------------
from typing import NamedTuple  # noqa: E402  (kept with the task 2.7 code)

from .sharing import lagrange_coefficient  # noqa: E402


class Combination(NamedTuple):
    """Result of task 2.7: the rebuilt m and the values to print in the log."""
    m: int
    S: list            # the t member indices that were used
    lambdas: dict      # i -> lambda_i
    D: int             # product of d_i^lambda_i = c1^s


def combine_decryption_shares(decryption_shares: dict, c2: int, t: int, p: int, q: int) -> Combination:
    """Task 2.7 (P2): Lagrange-combine t accepted decryption shares.

    decryption_shares: {i: d_i} for the ACCEPTED members only (d_i = c1^(s_i)).
    S = the t smallest indices; lambda_i from sharing.lagrange_coefficient;
    D = product of d_i^(lambda_i) mod p  (= c1^s, because sum lambda_i*s_i = s);
    m = c2 * D^(-1) mod p.
    Raises ValueError if fewer than t shares were accepted.
    """
    if len(decryption_shares) < t:
        raise ValueError(f"only {len(decryption_shares)} accepted decryption shares, need t={t}")
    S = sorted(decryption_shares)[:t]
    lambdas = {i: lagrange_coefficient(i, S, q) for i in S}
    D = 1
    for i in S:
        D = D * pow(decryption_shares[i], lambdas[i], p) % p
    m = c2 * pow(D, -1, p) % p
    return Combination(m, S, lambdas, D)