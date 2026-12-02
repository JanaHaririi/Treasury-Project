"""Milestone 2 Shamir sharing and public commitments."""
import secrets


def evaluate_polynomial(coefficients: list[int], x: int, q: int) -> int:
    """Task 2.1: f(x) = a0 + a1*x + ... + a(t-1)*x^(t-1) mod q, using Horner's method.

    coefficients[0] is the secret s, coefficients[j] is a_j.
    Horner: start from the last coefficient, then result = result*x + a_j.
    """
    result = 0
    for a in reversed(coefficients):
        result = (result * x + a) % q
    return result


def make_shares(secret: int, t: int, n: int, q: int) -> tuple[list[int], list[int]]:
    """Task 2.1: random degree-(t-1) polynomial with f(0) = secret; return coefficients and shares.

    coefficients = [s, a1, ..., a(t-1)], each a_j random in Z_q (from secrets, never random).
    shares[i-1] = s_i = f(i) for member M_i, i = 1..n.
    t and n are parameters (the project uses t=3, n=5).
    """
    if not 1 <= t <= n:
        raise ValueError(f"need 1 <= t <= n, got t={t}, n={n}")
    if n >= q:
        raise ValueError("n must be smaller than q")
    if not 0 <= secret < q:
        raise ValueError("secret must be in Z_q")
    coefficients = [secret] + [secrets.randbelow(q) for _ in range(t - 1)]
    shares = [evaluate_polynomial(coefficients, i, q) for i in range(1, n + 1)]
    return coefficients, shares


def verify_share(share: int, member_index: int, commitments: list[int], p: int, q: int, g: int) -> bool:
    """TODO (P4, task 2.3): check g^share equals C0*C1^i*... modulo p."""
    raise NotImplementedError


def lagrange_coefficient(i: int, selected_indices: list[int], q: int) -> int:
    """TODO (P2, task 2.7): coefficient at zero for selected member i; use modular inverses."""
    raise NotImplementedError