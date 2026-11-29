"""Tasks 1.6 - 1.8 tests: registration, interactive login and non-interactive login."""
import unittest

from treasury import login
from treasury.config import G, P, Q
from treasury.encoding import H


class RegistrationTests(unittest.TestCase):
    def test_X_M_is_g_to_the_secret(self):
        x_M, X_M = login.new_login_secret()
        self.assertTrue(0 < x_M < Q)
        self.assertEqual(X_M, pow(G, x_M, P))


class InteractiveLoginTests(unittest.TestCase):
    def setUp(self):
        self.x_M, self.X_M = login.new_login_secret()

    def test_right_secret_is_accepted(self):
        k, R = login.make_R()
        e = login.make_challenge()
        self.assertTrue(login.check_login(R, login.make_z(k, self.x_M, e), e, self.X_M))

    def test_wrong_secret_is_refused(self):
        k, R = login.make_R()
        e = login.make_challenge()
        self.assertFalse(login.check_login(R, login.make_z(k, self.x_M + 1, e), e, self.X_M))

    def test_z_for_another_challenge_is_refused(self):
        k, R = login.make_R()
        z = login.make_z(k, self.x_M, login.make_challenge())
        self.assertFalse(login.check_login(R, z, login.make_challenge(), self.X_M))

    def test_challenge_is_128_bits(self):
        self.assertTrue(all(login.make_challenge() < 2 ** 128 for _ in range(20)))
        self.assertTrue(any(login.make_challenge() >= 2 ** 120 for _ in range(20)))

    def test_bad_R_or_z_is_refused(self):
        k, R = login.make_R()
        e = login.make_challenge()
        z = login.make_z(k, self.x_M, e)
        self.assertFalse(login.check_login(P - 1, z, e, self.X_M))   # not in the subgroup
        self.assertFalse(login.check_login(R, z + Q, e, self.X_M))   # z not in Z_q

    def test_transcript_can_be_made_without_x_M(self):
        """Why the server learns nothing: pick e and z first, then R = g^z * X_M^(-e)."""
        e, z = login.make_challenge(), 12345
        R = pow(G, z, P) * pow(self.X_M, -e, P) % P
        self.assertTrue(login.check_login(R, z, e, self.X_M))

    def test_reusing_k_reveals_x_M(self):
        """Two answers for the same R: x_M = (z1 - z2) / (e1 - e2) mod q."""
        k, R = login.make_R()
        e1, e2 = login.make_challenge(), login.make_challenge()
        z1, z2 = login.make_z(k, self.x_M, e1), login.make_z(k, self.x_M, e2)
        self.assertEqual((z1 - z2) * pow(e1 - e2, -1, Q) % Q, self.x_M)


class NonInteractiveLoginTests(unittest.TestCase):
    def setUp(self):
        self.x_M, self.X_M = login.new_login_secret()
        self.N = login.make_nonce()

    def test_right_secret_is_accepted(self):
        R, z, e = login.make_noninteractive_login("M1", self.x_M, self.X_M, self.N)
        self.assertEqual(e, H("login", "M1", self.X_M, R, self.N, q=Q))
        self.assertEqual(login.check_noninteractive_login("M1", R, z, self.X_M, self.N), (True, e))

    def test_other_N_or_name_is_refused(self):
        R, z, _ = login.make_noninteractive_login("M1", self.x_M, self.X_M, self.N)
        self.assertFalse(login.check_noninteractive_login("M1", R, z, self.X_M, login.make_nonce())[0])
        self.assertFalse(login.check_noninteractive_login("M2", R, z, self.X_M, self.N)[0])


if __name__ == "__main__":
    unittest.main()
