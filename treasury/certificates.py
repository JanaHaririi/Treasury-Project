"""Milestone 1 certificate structure. Implement signing and verification."""
import json
from dataclasses import dataclass, asdict

from .config import GROUP
from .keys import certificate_file, sign

# Every certificate expires on this date (project specification).
DEFAULT_EXPIRES = "2026-12-31"


@dataclass
class Certificate:
    group: str
    name: str
    public_key: str
    expires: str
    sig: str = ""

    def unsigned_fields(self) -> dict:
        return {k: v for k, v in asdict(self).items() if k != "sig"}

    def to_dict(self) -> dict:
        return asdict(self)


def create_certificate(founder_private_key, name: str, public_key_pem: str,
                       expires: str = DEFAULT_EXPIRES, group: str = GROUP) -> Certificate:
    """Task 1.1: the founder signs canonical_json(unsigned_fields) with its ECDSA key.

    sig is the lowercase hex of the DER-encoded ECDSA-SHA256 signature.
    Leave group as it is; change it only to build the "certificate from another group" demo (task 1.2).
    """
    certificate = Certificate(group=group, name=name, public_key=public_key_pem, expires=expires)
    certificate.sig = sign(founder_private_key, certificate.unsigned_fields())
    return certificate


def save_certificate(certificate: Certificate) -> None:
    path = certificate_file(certificate.name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(certificate.to_dict(), indent=2), encoding="utf-8")


def load_certificate(name: str) -> dict:
    """The certificate the founder issued for <name>, as a dict ready to send."""
    return json.loads(certificate_file(name).read_text(encoding="utf-8"))


def verify_certificate(certificate: dict, founder_public_key, expected_name: str) -> bool:
    """TODO: verify founder signature, GROUP, expected name and expiry date."""
    raise NotImplementedError