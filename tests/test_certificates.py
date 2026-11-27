"""Task 1.2 tests: a good certificate is accepted, every bad one is refused."""
import unittest
from datetime import date

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from treasury.certificates import create_certificate, verify_certificate
from treasury.config import GROUP


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def pem(private_key) -> str:
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.founder = new_key()
        self.founder_pub = self.founder.public_key()
        self.member = new_key()
        self.today = date(2026, 11, 26)

    def make(self, signer=None, name="M1", group=GROUP, expires="2026-12-31"):
        cert = create_certificate(signer or self.founder, name, pem(self.member),
                                  expires=expires, group=group)
        return cert.to_dict()

    def check(self, cert, expected="M1"):
        return verify_certificate(cert, self.founder_pub, expected, today=self.today)

    def test_good_certificate_accepted(self):
        self.assertTrue(self.check(self.make()))

    def test_signed_by_someone_else_refused(self):
        self.assertFalse(self.check(self.make(signer=new_key())))

    def test_other_group_refused(self):
        self.assertFalse(self.check(self.make(group="11111111-22222222")))

    def test_wrong_name_refused(self):
        self.assertFalse(self.check(self.make(name="M2"), expected="M1"))

    def test_expired_refused(self):
        self.assertFalse(self.check(self.make(expires="2026-01-01")))

    def test_changed_field_refused(self):
        cert = self.make()
        cert["expires"] = "2030-12-31"  # changed after signing
        self.assertFalse(self.check(cert))

    def test_missing_field_refused(self):
        cert = self.make()
        del cert["sig"]
        self.assertFalse(self.check(cert))


if __name__ == "__main__":
    unittest.main()