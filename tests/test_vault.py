"""Task 2.4 tests: m, c1, c2, the file key, the encrypted file and the signed vault."""
import logging
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from treasury import vault_server
from treasury.config import G, P, Q, is_group_element
from treasury.keys import generate_keypair
from treasury.vault import (MAX_FILE_BYTES, VaultError, build_vault, decrypt_vault_file,
                            encrypt_m, fetch_vault, file_key, make_m, sign_vault,
                            verify_signed_vault)

FILE = b"Safe combination: 48-15-16-23-42\n"
LOG = logging.getLogger("test-vault")
LOG.addHandler(logging.NullHandler())
LOG.propagate = False


def new_vault(plaintext=FILE, name="treasure.txt"):
    """Test helper: a vault under h = g^s. Returns (s, m, vault)."""
    s = secrets.randbelow(Q)
    h = pow(G, s, P)
    _, m = make_m()
    _, c1, c2 = encrypt_m(m, h)
    return s, m, build_vault(plaintext, name, m, c1, c2)


class VaultMathsTests(unittest.TestCase):
    def test_m_c1_c2_are_group_elements(self):
        _, m, vault = new_vault()
        self.assertTrue(is_group_element(m))
        self.assertTrue(is_group_element(int(vault["c1"], 16)))
        self.assertTrue(is_group_element(int(vault["c2"], 16)))

    def test_c2_over_c1_to_the_s_is_m(self):
        # Test only: this is what t members do together, without anyone knowing s.
        s, m, vault = new_vault()
        c1, c2 = int(vault["c1"], 16), int(vault["c2"], 16)
        self.assertEqual(c2 * pow(pow(c1, s, P), -1, P) % P, m)

    def test_fresh_u_and_r_every_time(self):
        _, m1, v1 = new_vault()
        _, m2, v2 = new_vault()
        self.assertNotEqual(m1, m2)
        self.assertNotEqual(v1["c1"], v2["c1"])
        self.assertNotEqual(v1["nonce"], v2["nonce"])

    def test_file_key(self):
        _, m = make_m()
        self.assertEqual(len(file_key(m)), 32)
        self.assertEqual(file_key(m), file_key(m))
        self.assertNotEqual(file_key(m), file_key(m * G % P))


class VaultFileTests(unittest.TestCase):
    def test_m_opens_the_file(self):
        _, m, vault = new_vault()
        self.assertEqual(decrypt_vault_file(m, vault), FILE)

    def test_file_is_not_in_clear(self):
        _, _, vault = new_vault()
        self.assertNotIn(FILE.hex(), vault["ciphertext"])

    def test_wrong_m_does_not_open(self):
        _, m, vault = new_vault()
        with self.assertRaises(VaultError):
            decrypt_vault_file(m * G % P, vault)

    def test_changed_ciphertext_does_not_open(self):
        _, m, vault = new_vault()
        flipped = bytearray(bytes.fromhex(vault["ciphertext"]))
        flipped[0] ^= 1
        with self.assertRaises(VaultError):
            decrypt_vault_file(m, {**vault, "ciphertext": flipped.hex()})

    def test_file_is_tied_to_its_c1_and_c2(self):
        _, m, vault = new_vault()
        _, _, other = new_vault()
        with self.assertRaises(VaultError):
            decrypt_vault_file(m, {**vault, "c1": other["c1"]})

    def test_too_big_file_refused(self):
        _, m = make_m()
        with self.assertRaises(VaultError):
            build_vault(bytes(MAX_FILE_BYTES + 1), "big.bin", m, G, G)


class SignedVaultTests(unittest.TestCase):
    def setUp(self):
        self.founder = generate_keypair()
        self.s, self.m, vault = new_vault()
        self.signed = sign_vault(self.founder, vault)

    def test_good_signature(self):
        vault = verify_signed_vault(self.signed, self.founder.public_key())
        self.assertEqual(vault["c1"], int(self.signed["c1"], 16))
        self.assertEqual(decrypt_vault_file(self.m, vault), FILE)

    def test_changed_field_refused(self):
        for field in ("c1", "c2", "nonce", "ciphertext", "file_name"):
            changed = dict(self.signed)
            changed[field] = ("0" if changed[field][0] != "0" else "1") + changed[field][1:]
            with self.assertRaises(VaultError, msg=field):
                verify_signed_vault(changed, self.founder.public_key())

    def test_other_signer_refused(self):
        with self.assertRaises(VaultError):
            verify_signed_vault(self.signed, generate_keypair().public_key())

    def test_other_group_refused(self):
        signed = sign_vault(self.founder, {**self.signed, "group": "1-2-3"})
        with self.assertRaises(VaultError):
            verify_signed_vault(signed, self.founder.public_key())

    def test_c1_not_in_the_group_refused(self):
        signed = sign_vault(self.founder, {**self.signed, "c1": format(P - 1, "x")})
        with self.assertRaises(VaultError):
            verify_signed_vault(signed, self.founder.public_key())

    def test_missing_or_extra_field_refused(self):
        with self.assertRaises(VaultError):
            verify_signed_vault({k: v for k, v in self.signed.items() if k != "c2"},
                                self.founder.public_key())
        with self.assertRaises(VaultError):
            verify_signed_vault({**self.signed, "u": "1"}, self.founder.public_key())


class VaultServerTests(unittest.TestCase):
    def setUp(self):
        self.founder = generate_keypair()
        _, _, vault = new_vault()
        self.signed = sign_vault(self.founder, vault)
        self.dir = tempfile.TemporaryDirectory()
        path = Path(self.dir.name) / "vault.json"
        self.patch = mock.patch.object(vault_server, "server_vault_file", lambda: path)
        self.patch.start()
        vault_server._stored = None

    def tearDown(self):
        self.patch.stop()
        vault_server._stored = None
        self.dir.cleanup()

    def test_upload_then_get(self):
        reply = vault_server.handle_upload({"type": "upload-vault", "data": self.signed},
                                           self.founder.public_key(), LOG)
        self.assertTrue(reply["ok"])
        self.assertEqual(vault_server.get_vault_reply("M1", LOG)["data"], self.signed)

    def test_upload_with_bad_signature_refused(self):
        bad = {**self.signed, "c2": self.signed["c1"]}
        reply = vault_server.handle_upload({"type": "upload-vault", "data": bad},
                                           self.founder.public_key(), LOG)
        self.assertFalse(reply["ok"])
        self.assertFalse(vault_server.get_vault_reply("M1", LOG)["ok"])

    def test_member_fetches_and_checks_the_vault(self):
        vault_server.handle_upload({"type": "upload-vault", "data": self.signed},
                                   self.founder.public_key(), LOG)
        sent = []
        vault = fetch_vault(sent.append, lambda: vault_server.get_vault_reply("M1", LOG),
                            self.founder.public_key(), LOG)
        self.assertEqual(sent, [{"type": "get-vault"}])
        self.assertEqual(vault["c1"], int(self.signed["c1"], 16))


if __name__ == "__main__":
    unittest.main()
