
"""Milestone 2 Shamir sharing and public commitments."""
import secrets


def evaluate_polynomial(coefficients: list[int], x: int, q: int) -> int:
    """Task 2.1: Evaluate f(x) modulo q using Horner's method."""
    result = 0
    for a in reversed(coefficients):
        result = (result * x + a) % q
    return result


def make_shares(secret: int, t: int, n: int, q: int) -> tuple[list[int], list[int]]:
    """Task 2.1: Generate a random polynomial and distribute its shares."""
    if not 1 <= t <= n:
        raise ValueError(f"need 1 <= t <= n, got t={t}, n={n}")
    if n >= q:
        raise ValueError("n must be smaller than q")
    if not 0 <= secret < q:
        raise ValueError("secret must be in Z_q")

    coefficients = [secret] + [
        secrets.randbelow(q) for _ in range(t - 1)
    ]

    shares = [
        evaluate_polynomial(coefficients, i, q)
        for i in range(1, n + 1)
    ]

    return coefficients, shares


def verify_share(
    share: int,
    member_index: int,
    commitments: list[int],
    p: int,
    q: int,
    g: int
) -> bool:
    """Task 2.3: Verify a member's share against the public commitments.

    Checks:
        g^share = C0 * C1^i * C2^(i^2) * ... mod p
    """

    if isinstance(share, bool) or not isinstance(share, int):
        return False

    if not 0 <= share < q:
        return False

    if isinstance(member_index, bool) or not isinstance(member_index, int):
        return False

    if member_index < 1:
        return False

    if not isinstance(commitments, list) or not commitments:
        return False

    if (
        isinstance(p, bool) or not isinstance(p, int)
        or isinstance(q, bool) or not isinstance(q, int)
        or isinstance(g, bool) or not isinstance(g, int)
        or p <= 2 or q <= 1 or not 1 < g < p
    ):
        return False

    for commitment in commitments:
        if isinstance(commitment, bool) or not isinstance(commitment, int):
            return False

        if not 1 <= commitment < p:
            return False

        if pow(commitment, q, p) != 1:
            return False

    expected = 1

    for j, commitment in enumerate(commitments):
        exponent = pow(member_index, j, q)
        expected = (
            expected * pow(commitment, exponent, p)
        ) % p

    actual = pow(g, share, p)

    return actual == expected


def lagrange_coefficient(i: int, selected_indices: list[int], q: int) -> int:
    """Task 2.7 (P2): Calculate the Lagrange coefficient modulo q."""
    if len(set(selected_indices)) != len(selected_indices):
        raise ValueError("member indices in S must be different")

    if i not in selected_indices:
        raise ValueError(f"member {i} is not in S")

    if any(not 1 <= j < q for j in selected_indices):
        raise ValueError("member indices must be in 1..q-1")

    lam = 1

    for j in selected_indices:
        if j != i:
            lam = lam * j * pow(j - i, -1, q) % q

    return lam
