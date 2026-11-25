"""P-256 key pairs, key files and ECDSA signatures shared by every program (task 1.1).

Each program creates its own key pair with:   python -m treasury.keys --name M1

File layout (all under runtime/data):
    <name>/private_key.pem   private key, read only by program <name>
    public/founder.pub       founder's public key, read by every program
    public/<name>.pub        public key that <name> hands to the founder
    public/<name>.cert.json  certificate the founder issued for <name>
"""
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .config import DATA_DIR
from .encoding import canonical_json


# ---------- File locations ----------

def private_key_file(name: str) -> Path:
    return DATA_DIR / name / "private_key.pem"


def public_dir() -> Path:
    return DATA_DIR / "public"


def public_key_file(name: str) -> Path:
    return public_dir() / f"{name}.pub"


def founder_public_key_file() -> Path:
    return public_dir() / "founder.pub"


def certificate_file(name: str) -> Path:
    return public_dir() / f"{name}.cert.json"


# ---------- Keys ----------

def generate_keypair() -> ec.EllipticCurvePrivateKey:
    """New P-256 private key (it also holds the public key). Works for ECDSA and ECDH."""
    return ec.generate_private_key(ec.SECP256R1())


def public_key_pem(key) -> str:
    """PEM text of a public key. Accepts a private or a public key."""
    if isinstance(key, ec.EllipticCurvePrivateKey):
        key = key.public_key()
    return key.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def load_public_key_pem(pem: str) -> ec.EllipticCurvePublicKey:
    """Read a PEM public key and make sure it is a P-256 key."""
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("not a P-256 public key")
    return key


def public_key_x(key) -> int:
    """x coordinate of the public point, handy to print next to a check."""
    if isinstance(key, ec.EllipticCurvePrivateKey):
        key = key.public_key()
    return key.public_numbers().x


def save_private_key(key: ec.EllipticCurvePrivateKey, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))


def load_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def save_public_key(key, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(public_key_pem(key), encoding="ascii")


def load_public_key(path: Path) -> ec.EllipticCurvePublicKey:
    return load_public_key_pem(path.read_text(encoding="ascii"))


def load_founder_public_key() -> ec.EllipticCurvePublicKey:
    """founder.pub: every program uses it to check certificates."""
    return load_public_key(founder_public_key_file())


def load_own_private_key(name: str) -> ec.EllipticCurvePrivateKey:
    """Program <name> loads its own private key. Never call this for another program."""
    return load_private_key(private_key_file(name))


def create_own_keypair(name: str) -> ec.EllipticCurvePrivateKey:
    """Run by program <name> itself: the private key stays in its own folder,
    and only the public key goes to the shared public folder for the founder."""
    key = generate_keypair()
    save_private_key(key, private_key_file(name))
    save_public_key(key, public_key_file(name))
    return key


# ---------- Signatures ----------

def sign(private_key: ec.EllipticCurvePrivateKey, value) -> str:
    """ECDSA-SHA256 signature on canonical_json(value), as lowercase hex of the DER bytes."""
    return private_key.sign(canonical_json(value), ec.ECDSA(hashes.SHA256())).hex()


def verify(public_key: ec.EllipticCurvePublicKey, value, sig_hex: str) -> bool:
    """True only if sig_hex is a valid signature on canonical_json(value)."""
    try:
        public_key.verify(bytes.fromhex(sig_hex), canonical_json(value), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def signature_rs(sig_hex: str) -> tuple:
    """(r, s) inside a hex signature: print r next to a check, or use both in attack A2."""
    return decode_dss_signature(bytes.fromhex(sig_hex))


# ---------- Command line ----------

def main() -> None:
    from .cli import build_parser, member_names, parse_args
    from .config import validate_group
    from .logging_utils import get_logger, short

    parser = build_parser(None)
    args = parse_args(parser)
    allowed = ["server", *member_names(args.n), "mallory"]
    if args.name not in allowed:
        parser.error("--name must be one of: " + ", ".join(allowed))
    validate_group()
    log = get_logger(args.name)
    key = create_own_keypair(args.name)
    log.info("created own P-256 key pair: public key x=%s; private key kept in %s; public key written to %s",
             short(public_key_x(key)), private_key_file(args.name), public_key_file(args.name))


if __name__ == "__main__":
    main()
