"""Task 2.7 tests: Lagrange coefficients, combining d_i into m, and opening the vault.

Until P3's task 2.5 is in, the decryption shares are made here as d_i = c1^(s_i)
(sample values, as the task plan says).
"""
import itertools
import logging
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from treasury import vault_server
from treasury.commitments import make_commitments, vault_public_key
from treasury.config import G, P, Q
from treasury.keys import generate_keypair
from treasury.opening import combine_decryption_shares
from treasury.sharing import lagrange_coefficient, make_shares
from treasury.vault import (VaultError, build_vault, decrypt_vault_file, encrypt_m, make_m,
                            sign_vault)

FILE = b"Safe combination: 48-15-16-23-42\n"
LOG = logging.getLogger("test-combine")
LOG.addHandler(logging.NullHandler())
LOG.propagate = False


def setup_club(t=3, n=5):
    """Test helper: shares, h = C0, a vault, and every member's d_i = c1^(s_i)."""
    coefficients, shares = make_shares(secrets.randbelow(Q), t, n, Q)
    h = vault_public_key(make_commitments(coefficients, P, G))
    _, m = make_m()
    _, c1, c2 = encrypt_m(m, h)
    vault = build_vault(FILE, "treasure.txt", m, c1, c2)
    d = {i: pow(c1, shares[i - 1], P) for i in range(1, n + 1)}
    return coefficients[0], shares, m, c2, vault, d


class LagrangeTests(unittest.TestCase):
    def test_small_numbers(self):
        # S = {1, 2, 3}, q = 97:
        # lambda1 = 2*3 / ((2-1)(3-1)) = 3,  lambda2 = 1*3 / ((1-2)(3-2)) = -3 = 94,
        # lambda3 = 1*2 / ((1-3)(2-3)) = 1
        self.assertEqual(lagrange_coefficient(1, [1, 2, 3], 97), 3)
        self.assertEqual(lagrange_coefficient(2, [1, 2, 3], 97), 94)
        self.assertEqual(lagrange_coefficient(3, [1, 2, 3], 97), 1)

    def test_one_member_alone(self):
        self.assertEqual(lagrange_coefficient(4, [4], Q), 1)

    def test_lambdas_rebuild_s_for_every_3_of_5(self):
        coefficients, shares = make_shares(secrets.randbelow(Q), 3, 5, Q)
        for S in itertools.combinations(range(1, 6), 3):
            total = sum(lagrange_coefficient(i, list(S), Q) * shares[i - 1] for i in S) % Q
            self.assertEqual(total, coefficients[0], msg=str(S))

    def test_bad_sets_refused(self):
        with self.assertRaises(ValueError):
            lagrange_coefficient(4, [1, 2, 3], Q)      # i not in S
        with self.assertRaises(ValueError):
            lagrange_coefficient(1, [1, 1, 3], Q)      # same member twice
        with self.assertRaises(ValueError):
            lagrange_coefficient(1, [0, 1, 3], Q)      # index 0 would be f(0) = s


class CombineTests(unittest.TestCase):
    def setUp(self):
        self.s, self.shares, self.m, self.c2, self.vault, self.d = setup_club()

    def open_with(self, members, t=3):
        result = combine_decryption_shares({i: self.d[i] for i in members}, self.c2, t, P, Q)
        return result, decrypt_vault_file(result.m, self.vault)

    def test_m1_m3_m5_and_m2_m4_m5_give_the_same_file(self):
        r1, file1 = self.open_with([1, 3, 5])
        r2, file2 = self.open_with([2, 4, 5])
        self.assertEqual(r1.m, self.m)
        self.assertEqual(r2.m, self.m)
        self.assertEqual(file1, FILE)
        self.assertEqual(file2, FILE)

    def test_every_3_of_5_opens(self):
        for S in itertools.combinations(range(1, 6), 3):
            self.assertEqual(self.open_with(S)[1], FILE, msg=str(S))

    def test_D_is_c1_to_the_s(self):
        result, _ = self.open_with([1, 2, 3])
        c1 = int(self.vault["c1"], 16)
        self.assertEqual(result.D, pow(c1, self.s, P))

    def test_more_than_t_uses_t_of_them(self):
        result, file = self.open_with([1, 2, 3, 4, 5])
        self.assertEqual(result.S, [1, 2, 3])
        self.assertEqual(file, FILE)

    def test_two_members_cannot_open(self):
        with self.assertRaises(ValueError):
            combine_decryption_shares({1: self.d[1], 2: self.d[2]}, self.c2, 3, P, Q)
        # Even if they pretend t = 2, they get a wrong m.
        result = combine_decryption_shares({1: self.d[1], 2: self.d[2]}, self.c2, 2, P, Q)
        self.assertNotEqual(result.m, self.m)
        with self.assertRaises(VaultError):
            decrypt_vault_file(result.m, self.vault)

    def test_a5_damage_one_wrong_d_breaks_the_opening(self):
        cheated = {1: self.d[1], 2: self.d[2], 3: self.d[3] * G % P}   # M3 sends d_3 * g
        result = combine_decryption_shares(cheated, self.c2, 3, P, Q)
        with self.assertRaises(VaultError):
            decrypt_vault_file(result.m, self.vault)

    def test_a5_without_m3_the_vault_opens(self):
        self.assertEqual(self.open_with([1, 2, 4])[1], FILE)

    def test_other_t_and_n(self):
        for t, n in [(2, 4), (4, 5), (5, 5), (1, 1), (4, 7)]:
            _, _, m, c2, vault, d = setup_club(t, n)
            for S in [range(1, t + 1), range(n - t + 1, n + 1)]:
                result = combine_decryption_shares({i: d[i] for i in S}, c2, t, P, Q)
                self.assertEqual(result.m, m, msg=f"t={t} n={n} S={list(S)}")
                self.assertEqual(decrypt_vault_file(result.m, vault), FILE)


class OpenVaultOnServerTests(unittest.TestCase):
    def setUp(self):
        _, _, _, _, vault, self.d = setup_club()
        founder = generate_keypair()
        self.dir = tempfile.TemporaryDirectory()
        base = Path(self.dir.name)
        self.patches = [mock.patch.object(vault_server, "server_vault_file", lambda: base / "vault.json"),
                        mock.patch.object(vault_server, "opened_dir", lambda: base / "opened")]
        for patch in self.patches:
            patch.start()
        vault_server._stored = None
        vault_server.handle_upload({"type": "upload-vault", "data": sign_vault(founder, vault)},
                                   founder.public_key(), LOG)
        self.opened = base / "opened" / "treasure.txt"

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        vault_server._stored = None
        self.dir.cleanup()

    def test_three_accepted_shares_open_the_vault(self):
        self.assertEqual(vault_server.open_vault({i: self.d[i] for i in (1, 3, 5)}, 3, LOG), FILE)
        self.assertEqual(self.opened.read_bytes(), FILE)

    def test_two_shares_do_not_open(self):
        self.assertIsNone(vault_server.open_vault({1: self.d[1], 2: self.d[2]}, 3, LOG))
        self.assertFalse(self.opened.exists())

    def test_wrong_share_does_not_open(self):
        cheated = {1: self.d[1], 2: self.d[2], 3: self.d[3] * G % P}
        self.assertIsNone(vault_server.open_vault(cheated, 3, LOG))
        self.assertFalse(self.opened.exists())


if __name__ == "__main__":
    unittest.main()
