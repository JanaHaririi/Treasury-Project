"""Milestone 1 certificate structure. Implement signing and verification."""
import json
from dataclasses import dataclass, asdict
from datetime import date

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .config import GROUP
from .encoding import canonical_json
from .keys import certificate_file, sign

# Every certificate expires on this date (project specification).
DEFAULT_EXPIRES = "2026-12-31"

CERT_FIELDS = ("group", "name", "public_key", "expires", "sig")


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


# ---------------------------------------------------------------------------
# Task 1.2: certificate checks
# ---------------------------------------------------------------------------

def _as_public_key(key):
    """Accept the founder key as a key object, PEM text or PEM bytes."""
    if isinstance(key, str):
        key = key.encode("ascii")
    if isinstance(key, bytes):
        key = serialization.load_pem_public_key(key)
    return key


def _short(value) -> str:
    """First 8 characters of a value, for the log lines."""
    return str(value)[:8]


def verify_certificate(certificate: dict, founder_public_key, expected_name: str,
                       log=None, today: date | None = None) -> bool:
    """Task 1.2: accept a certificate only if ALL four checks pass:

    1. the founder's ECDSA signature on canonical_json(the other four fields) verifies,
    2. group equals our GROUP,
    3. name is the one we expect,
    4. it has not expired.

    Each check is logged with its values. Returns True (accept) or False (reject).
    """
    def log_line(level: str, message: str) -> None:
        if log is not None:
            getattr(log, level)(message)

    # 0. Shape check: the certificate must have exactly the five fields.
    if not isinstance(certificate, dict) or set(certificate) != set(CERT_FIELDS):
        log_line("warning", f"certificate REJECTED: wrong fields "
                            f"{sorted(certificate) if isinstance(certificate, dict) else type(certificate).__name__}")
        return False

    name = certificate["name"]
    group = certificate["group"]
    expires = certificate["expires"]
    sig_hex = certificate["sig"]
    unsigned = {k: certificate[k] for k in CERT_FIELDS if k != "sig"}

    # 1. Founder signature.
    try:
        _as_public_key(founder_public_key).verify(
            bytes.fromhex(sig_hex),
            canonical_json(unsigned),
            ec.ECDSA(hashes.SHA256()),
        )
    except (InvalidSignature, ValueError, TypeError):
        log_line("warning", f"certificate {name}: founder signature FAILED "
                            f"(sig={_short(sig_hex)}), REJECTED")
        return False
    log_line("info", f"certificate {name}: founder signature OK (sig={_short(sig_hex)})")

    # 2. Group.
    if group != GROUP:
        log_line("warning", f"certificate {name}: group FAILED "
                            f"(got {group}, expected {GROUP}), REJECTED")
        return False
    log_line("info", f"certificate {name}: group OK ({group})")

    # 3. Expected name.
    if name != expected_name:
        log_line("warning", f"certificate {name}: name FAILED "
                            f"(got {name}, expected {expected_name}), REJECTED")
        return False
    log_line("info", f"certificate {name}: name OK (expected {expected_name})")

    # 4. Expiry date (valid up to and including the expiry day).
    today = today or date.today()
    try:
        expiry_date = date.fromisoformat(expires)
    except (ValueError, TypeError):
        log_line("warning", f"certificate {name}: expiry FAILED "
                            f"(bad date {expires!r}), REJECTED")
        return False
    if today > expiry_date:
        log_line("warning", f"certificate {name}: expiry FAILED "
                            f"(expired {expires}, today {today}), REJECTED")
        return False
    log_line("info", f"certificate {name}: expiry OK (expires {expires}, today {today})")

    log_line("info", f"certificate {name}: ACCEPTED")
    return True