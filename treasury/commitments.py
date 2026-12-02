"""Task 2.2 (Person 1): public commitments to the sharing polynomial, h and h_i.

The founder computes C0 = g^s and Cj = g^aj (mod p) from the polynomial
coefficients [s, a1, ..., a(t-1)]. Everyone can then compute:
    h   = C0                                   the vault's public key
    h_i = C0 * C1^i * C2^(i^2) * ... mod p     member i's verification key
Because s_i = f(i), a correct share always satisfies g^(s_i) = h_i mod p.
"""


def make_commitments(coefficients: list[int], p: int, g: int) -> list[int]:
    """C_j = g^(a_j) mod p for every coefficient (C0 = g^s)."""
    return [pow(g, a, p) for a in coefficients]


def vault_public_key(commitments: list[int]) -> int:
    """h = C0."""
    return commitments[0]


def verification_key(commitments: list[int], i: int, p: int, q: int) -> int:
    """h_i = product over j of C_j^(i^j) mod p (one factor per C_j, works for any t)."""
    h_i = 1
    for j, C in enumerate(commitments):
        h_i = h_i * pow(C, pow(i, j, q), p) % p
    return h_i


def commitments_to_hex(commitments: list[int]) -> list[str]:
    """Large numbers are sent as lowercase hex strings (project rule)."""
    return [format(C, "x") for C in commitments]


def commitments_from_hex(values: list[str]) -> list[int]:
    return [int(v, 16) for v in values]