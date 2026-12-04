"""Tasks 2.5 and 2.6 tests: decryption shares d_i = c1^(s_i) and their proofs."""
import secrets
import unittest

from treasury.commitments import make_commitments, verification_key
from treasury.config import G, P, Q
from treasury.opening import combine_decryption_shares, make_decryption_share, proof_hash, verify_decryption_share
from treasury.sharing import make_shares


class DecryptionProofTests(unittest.TestCase):
    def setUp(self):
        # Sample values, as the task plan says: shares of a random s, and a random c1 = g^r.
        coefficients, self.shares = make_shares(secrets.randbelow(Q), 3, 5, Q)
        self.s = coefficients[0]
        self.commitments = make_commitments(coefficients, P, G)
        self.c1 = pow(G, secrets.randbelow(Q), P)

    def share_of(self, i):
        h_i = verification_key(self.commitments, i, P, Q)
        return h_i, make_decryption_share(self.shares[i - 1], i, self.c1, h_i)

    def check(self, i, h_i, msg):
        return verify_decryption_share(i, self.c1, h_i, msg["d"], msg["T1"], msg["T2"], msg["z"])

    def test_honest_share_is_accepted(self):
        for i in range(1, 6):
            h_i, msg = self.share_of(i)
            self.assertEqual(msg["d"], pow(self.c1, self.shares[i - 1], P))
            self.assertTrue(self.check(i, h_i, msg))

    def test_proof_equations_by_hand(self):
        h3, msg = self.share_of(3)
        e = proof_hash(3, self.c1, h3, msg["d"], msg["T1"], msg["T2"])
        self.assertEqual(pow(G, msg["z"], P), msg["T1"] * pow(h3, e, P) % P)
        self.assertEqual(pow(self.c1, msg["z"], P), msg["T2"] * pow(msg["d"], e, P) % P)

    def test_A5_d_times_g_is_rejected(self):
        h3, msg = self.share_of(3)
        msg["d"] = msg["d"] * G % P
        self.assertFalse(self.check(3, h3, msg))

    def test_someone_elses_share_is_rejected(self):
        h1 = verification_key(self.commitments, 1, P, Q)
        msg = make_decryption_share(self.shares[1], 1, self.c1, h1)  # M1 uses s_2
        self.assertFalse(self.check(1, h1, msg))

    def test_proof_for_another_member_is_rejected(self):
        h1, msg = self.share_of(1)
        self.assertFalse(self.check(2, verification_key(self.commitments, 2, P, Q), msg))

    def test_changed_proof_values_are_rejected(self):
        h2, msg = self.share_of(2)
        for key in ("T1", "T2"):
            self.assertFalse(self.check(2, h2, {**msg, key: msg[key] * G % P}))
        self.assertFalse(self.check(2, h2, {**msg, "z": (msg["z"] + 1) % Q}))
        self.assertFalse(self.check(2, h2, {**msg, "z": msg["z"] + Q}))   # z not in Z_q
        self.assertFalse(self.check(2, h2, {**msg, "d": P - 1}))          # not in the subgroup

    def test_fresh_w_each_time(self):
        h1, first = self.share_of(1)
        _, second = self.share_of(1)
        self.assertEqual(first["d"], second["d"])
        self.assertNotEqual(first["T1"], second["T1"])

    def test_accepted_shares_combine_to_c1_to_the_s(self):
        accepted = {i: self.share_of(i)[1]["d"] for i in (1, 3, 5)}
        result = combine_decryption_shares(accepted, 1, 3, P, Q)   # c2 = 1, so m = D^-1
        self.assertEqual(result.D, pow(self.c1, self.s, P))


if __name__ == "__main__":
    unittest.main()
