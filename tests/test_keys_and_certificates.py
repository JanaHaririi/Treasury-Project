import logging
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

from treasury import founder, keys
from treasury.certificates import DEFAULT_EXPIRES, create_certificate, load_certificate
from treasury.config import GROUP


class SignatureTests(unittest.TestCase):
    def test_sign_and_verify(self):
        key = keys.generate_keypair()
        value = ["hs-server", GROUP, "M1", "04ab", "04cd"]
        sig = keys.sign(key, value)
        self.assertTrue(keys.verify(key.public_key(), value, sig))
        self.assertFalse(keys.verify(key.public_key(), value + ["changed"], sig))
        self.assertFalse(keys.verify(keys.generate_keypair().public_key(), value, sig))
        self.assertFalse(keys.verify(key.public_key(), value, "not-hex"))
        r, s = keys.signature_rs(sig)
        self.assertTrue(r > 0 and s > 0)

    def test_pem_round_trip(self):
        key = keys.generate_keypair()
        loaded = keys.load_public_key_pem(keys.public_key_pem(key))
        self.assertEqual(keys.public_key_x(loaded), keys.public_key_x(key))


class CertificateTests(unittest.TestCase):
    def test_certificate_fields_and_signature(self):
        founder_key = keys.generate_keypair()
        member_pem = keys.public_key_pem(keys.generate_keypair())
        cert = create_certificate(founder_key, "M1", member_pem)
        self.assertEqual(cert.unsigned_fields(), {"group": GROUP, "name": "M1",
                                                  "public_key": member_pem, "expires": DEFAULT_EXPIRES})
        self.assertTrue(keys.verify(founder_key.public_key(), cert.unsigned_fields(), cert.sig))

    def test_changed_certificate_fails(self):
        founder_key = keys.generate_keypair()
        cert = create_certificate(founder_key, "M1", keys.public_key_pem(keys.generate_keypair()))
        changed = dict(cert.unsigned_fields(), name="M2")
        self.assertFalse(keys.verify(founder_key.public_key(), changed, cert.sig))


class FounderCertifyTests(unittest.TestCase):
    def test_certify_everyone(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(keys, "DATA_DIR", Path(tmp)):
            names = ["server", "M1", "M2", "M3"]
            own_keys = {name: keys.create_own_keypair(name) for name in names}
            log = logging.getLogger("treasury.test-founder")
            with self.assertLogs(log):
                founder.certify(Namespace(n=3), log)

            founder_public = keys.load_founder_public_key()
            for name in names:
                cert = load_certificate(name)
                fields = {k: v for k, v in cert.items() if k != "sig"}
                self.assertTrue(keys.verify(founder_public, fields, cert["sig"]))
                self.assertEqual(cert["public_key"], keys.public_key_pem(own_keys[name]))
            # Private keys stay in each program's own folder, never in the public folder.
            self.assertFalse(any(p.name.endswith(".pem") for p in keys.public_dir().iterdir()))

    def test_certify_stops_if_a_public_key_is_missing(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(keys, "DATA_DIR", Path(tmp)):
            keys.create_own_keypair("server")
            log = logging.getLogger("treasury.test-founder")
            with self.assertLogs(log), self.assertRaises(SystemExit):
                founder.certify(Namespace(n=2), log)


if __name__ == "__main__":
    unittest.main()
