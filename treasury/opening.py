"""Milestone 2 verifiable decryption shares (tasks 2.5 and 2.6, Person 3) and combining (task 2.7, Person 2).

2.5: member i sends d_i = c1^(s_i) mod p with a proof that it used its real share s_i:
     random w, T1 = g^w, T2 = c1^w, e = H("dec", i, c1, h_i, d_i, T1, T2), z = w + e*s_i mod q
2.6: the server accepts d_i only if  g^z = T1 * h_i^e  and  c1^z = T2 * d_i^e  (mod p).

Why it works: g^z = g^w * (g^s_i)^e = T1 * h_i^e, and c1^z = c1^w * (c1^s_i)^e = T2 * d_i^e.
The same z passes both checks only if log_g(h_i) = log_c1(d_i), so a member who sends
anything other than c1^(s_i) (for example d_i * g, attack A5) fails the second check.
"""
import secrets

from .config import G, P, Q, is_group_element
from .encoding import H


def proof_hash(i: int, c1: int, h_i: int, d: int, T1: int, T2: int) -> int:
    """e = H("dec", i, c1, h_i, d_i, T1, T2)."""
    return H("dec", i, c1, h_i, d, T1, T2, q=Q)


def make_decryption_share(share: int, member_index: int, c1: int, h_i: int) -> dict:
    """Task 2.5: d_i = c1^(s_i) and the proof. Returns {"d", "T1", "T2", "z"} as ints."""
    d = pow(c1, share, P)
    w = secrets.randbelow(Q)
    T1, T2 = pow(G, w, P), pow(c1, w, P)
    e = proof_hash(member_index, c1, h_i, d, T1, T2)
    z = (w + e * share) % Q
    return {"d": d, "T1": T1, "T2": T2, "z": z}


def verify_decryption_share(member_index: int, c1: int, h_i: int, d: int, T1: int, T2: int, z: int) -> bool:
    """Task 2.6: d_i, T1 and T2 must be group elements, z in Z_q, and both equations must hold.

    With --weak no-proof the server does not call this (attack A5).
    """
    if not (is_group_element(d) and is_group_element(T1) and is_group_element(T2)) or not 0 <= z < Q:
        return False
    e = proof_hash(member_index, c1, h_i, d, T1, T2)
    return pow(G, z, P) == T1 * pow(h_i, e, P) % P and pow(c1, z, P) == T2 * pow(d, e, P) % P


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