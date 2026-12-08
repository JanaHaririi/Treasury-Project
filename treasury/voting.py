"""Milestone 3 encrypted yes/no ballots (task 3.2, Person 2).

A member encrypts its vote v (1 = yes, 0 = no) under the treasury key h = g^s:
    fresh r,  c1 = g^r mod p,  c2 = g^v * h^r mod p
and signs ["ballot", GROUP, name, vote number, c1, c2] with its ECDSA key.

Multiplying every ballot gives C1 = g^(sum r) and C2 = g^T * h^(sum r), so the
threshold decryption of (C1, C2) (task 3.4) reveals only the total T, never one vote.
"""
import secrets

from .config import GROUP
from .keys import verify


def encrypt_vote(vote: int, public_key: int, p: int, q: int, g: int) -> tuple[int, int]:
    """ElGamal-style encryption of v in {0,1}: (g^r, g^v * h^r) with a fresh r in [1, q-1].

    r is a local value that is never returned, stored or logged.
    """
    if isinstance(vote, bool) or vote not in (0, 1):
        raise ValueError("vote must be 0 (no) or 1 (yes)")
    if not (1 < public_key < p and pow(public_key, q, p) == 1):
        raise ValueError("public key h is not an element of the group")

    r = 1 + secrets.randbelow(q - 1)
    c1 = pow(g, r, p)
    c2 = pow(g, vote, p) * pow(public_key, r, p) % p
    return c1, c2


def ballot_transcript(group: str, member_name: str, vote_number: int,
                      c1: int, c2: int) -> list:
    return ["ballot", group, member_name, vote_number, c1, c2]


def verify_ballot(public_key, member_name: str, vote_number: int,
                  c1: int, c2: int, sig: str, p: int, q: int) -> bool:
    """Check c1, c2 are group elements and the member's ECDSA signature on the ballot.

    The one-ballot-per-member rule is enforced by the server's BallotBox (task 3.3).
    """
    for c in (c1, c2):
        if not (1 < c < p and pow(c, q, p) == 1):
            return False
    if not isinstance(sig, str):
        return False
    return verify(public_key, ballot_transcript(GROUP, member_name, vote_number, c1, c2), sig)