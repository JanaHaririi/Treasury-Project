
"""Tests for Shamir sharing, polynomial commitments, and share verification."""
import itertools
import secrets
import unittest

from treasury.config import G, P, Q
from treasury.commitments import make_commitments
from treasury.sharing import (
    evaluate_polynomial,
    make_shares,
    verify_share,
)


def rebuild_secret(points: dict, q: int) -> int:
    """Test helper only: Lagrange interpolation at 0."""
    s = 0
    for i, y in points.items():
        lam = 1
        for j in points:
            if j != i:
                lam = lam * j * pow(j - i, -1, q) % q
        s = (s + y * lam) % q
    return s


class SharingTests(unittest.TestCase):

    # ---------------- Task 2.1: Shamir sharing ----------------

    def test_horner_small_numbers(self):
        # f(x) = 5 + 2x + 3x^2 mod 97, f(4) = 61
        self.assertEqual(evaluate_polynomial([5, 2, 3], 4, 97), 61)

    def test_f0_is_the_secret(self):
        s = secrets.randbelow(Q)
        coefficients, _ = make_shares(s, 3, 5, Q)
        self.assertEqual(coefficients[0], s)
        self.assertEqual(evaluate_polynomial(coefficients, 0, Q), s)

    def test_shape_and_shares(self):
        s = secrets.randbelow(Q)
        coefficients, shares = make_shares(s, 3, 5, Q)
        self.assertEqual(len(coefficients), 3)
        self.assertEqual(len(shares), 5)

        for i, share in enumerate(shares, start=1):
            self.assertEqual(share, evaluate_polynomial(coefficients, i, Q))
            self.assertTrue(0 <= share < Q)

    def test_any_3_of_5_give_the_secret(self):
        s = secrets.randbelow(Q)
        _, shares = make_shares(s, 3, 5, Q)

        for group in itertools.combinations(range(1, 6), 3):
            self.assertEqual(
                rebuild_secret({i: shares[i - 1] for i in group}, Q),
                s,
            )

    def test_other_t_and_n(self):
        for t, n in [(2, 4), (4, 5), (1, 1), (5, 5)]:
            s = secrets.randbelow(Q)
            _, shares = make_shares(s, t, n, Q)

            self.assertEqual(len(shares), n)

            first_t = {i: shares[i - 1] for i in range(1, t + 1)}
            self.assertEqual(rebuild_secret(first_t, Q), s)

    def test_fresh_random_coefficients(self):
        c1, _ = make_shares(7, 3, 5, Q)
        c2, _ = make_shares(7, 3, 5, Q)
        self.assertNotEqual(c1[1:], c2[1:])

    def test_bad_parameters_refused(self):
        with self.assertRaises(ValueError):
            make_shares(1, 4, 3, Q)

        with self.assertRaises(ValueError):
            make_shares(1, 0, 3, Q)

    # ---------------- Task 2.3: Share verification ----------------

    def test_valid_shares_are_accepted(self):
        coefficients = [17, 5, 9]
        commitments = make_commitments(coefficients, P, G)

        for member_index in range(1, 6):
            share = evaluate_polynomial(coefficients, member_index, Q)

            self.assertTrue(
                verify_share(share, member_index, commitments, P, Q, G)
            )

    def test_tampered_share_is_rejected(self):
        coefficients = [17, 5, 9]
        commitments = make_commitments(coefficients, P, G)

        share = evaluate_polynomial(coefficients, 1, Q)
        tampered_share = (share + 1) % Q

        self.assertFalse(
            verify_share(tampered_share, 1, commitments, P, Q, G)
        )

    def test_share_for_wrong_member_is_rejected(self):
        coefficients = [17, 5, 9]
        commitments = make_commitments(coefficients, P, G)

        share = evaluate_polynomial(coefficients, 1, Q)

        self.assertFalse(
            verify_share(share, 2, commitments, P, Q, G)
        )

    def test_tampered_commitment_is_rejected(self):
        coefficients = [17, 5, 9]
        commitments = make_commitments(coefficients, P, G)

        # Change C1 while keeping it a valid subgroup element.
        tampered_commitments = commitments.copy()
        tampered_commitments[1] = pow(G, 6, P)

        share = evaluate_polynomial(coefficients, 1, Q)

        self.assertFalse(
            verify_share(share, 1, tampered_commitments, P, Q, G)
        )


if __name__ == "__main__":
    unittest.main()
