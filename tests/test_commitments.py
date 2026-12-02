"""Task 2.2 tests: commitments, h and h_i."""
import secrets
import unittest

from treasury.commitments import (commitments_from_hex, commitments_to_hex, make_commitments,
                                  vault_public_key, verification_key)
from treasury.config import G, P, Q, is_group_element
from treasury.sharing import make_shares


class CommitmentTests(unittest.TestCase):
    def setUp(self):
        self.s = secrets.randbelow(Q)
        self.coefficients, self.shares = make_shares(self.s, 3, 5, Q)
        self.C = make_commitments(self.coefficients, P, G)

    def test_one_commitment_per_coefficient(self):
        self.assertEqual(len(self.C), 3)
        for C in self.C:
            self.assertTrue(is_group_element(C))

    def test_h_is_g_to_the_s(self):
        self.assertEqual(vault_public_key(self.C), pow(G, self.s, P))

    def test_every_share_matches_its_h_i(self):
        for i, s_i in enumerate(self.shares, start=1):
            self.assertEqual(pow(G, s_i, P), verification_key(self.C, i, P, Q))

    def test_wrong_share_does_not_match(self):
        bad = (self.shares[2] + 1) % Q
        self.assertNotEqual(pow(G, bad, P), verification_key(self.C, 3, P, Q))

    def test_other_t_and_n(self):
        for t, n in [(2, 4), (4, 5)]:
            coefficients, shares = make_shares(secrets.randbelow(Q), t, n, Q)
            C = make_commitments(coefficients, P, G)
            self.assertEqual(len(C), t)
            for i, s_i in enumerate(shares, start=1):
                self.assertEqual(pow(G, s_i, P), verification_key(C, i, P, Q))

    def test_hex_round_trip(self):
        self.assertEqual(commitments_from_hex(commitments_to_hex(self.C)), self.C)


if __name__ == "__main__":
    unittest.main()