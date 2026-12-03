"""Task 2.4 (Person 2): the vault.

The founder locks a file under a key that nobody keeps:

    u random in Z_q,  m = g^u mod p              (m is the secret group element)
    r random in Z_q,  c1 = g^r,  c2 = m * h^r mod p   (ElGamal encryption of m under h = C0)
    file key = HKDF-SHA256(m as 256 bytes, no salt, info = "ICS505|" + GROUP + "|vault")
    encrypted file = AES-256-GCM(file key, random 12-byte nonce, file bytes)

Everything in the vault is public: c1, c2, the nonce and the ciphertext. Only m
opens it, and m can only be rebuilt from t decryption shares d_i = c1^(s_i)
(tasks 2.5 - 2.7): m = c2 / c1^s = c2 / h^r.

Signed vault format (big numbers and bytes as lowercase hex):
    {"group": GROUP, "file_name": "...", "c1": "...", "c2": "...",
     "nonce": "...", "ciphertext": "...",
     "sig": founder ECDSA signature on canonical_json of the other six fields}
"""
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import G, GROUP, P, Q, is_group_element
from .encoding import canonical_json
from .keys import sign, verify

KEY_BYTES = 32                      # AES-256
NONCE_BYTES = 12                    # AES-GCM nonce
M_BYTES = (P.bit_length() + 7) // 8  # 256 bytes: m written as a fixed-length number
MAX_FILE_BYTES = 1024 * 1024        # 1 MiB: the hex ciphertext must fit in one 4 MiB frame
VAULT_FIELDS = ("group", "file_name", "c1", "c2", "nonce", "ciphertext")


class VaultError(ValueError):
    """The vault is malformed, wrongly signed, or does not decrypt."""


# ---------- the maths ----------

def make_m() -> tuple[int, int]:
    """Random u in Z_q (from secrets) and m = g^u mod p. Returns (u, m)."""
    u = secrets.randbelow(Q - 1) + 1
    return u, pow(G, u, P)


def encrypt_m(m: int, h: int) -> tuple[int, int, int]:
    """ElGamal: fresh r, c1 = g^r, c2 = m * h^r mod p. Returns (r, c1, c2)."""
    r = secrets.randbelow(Q - 1) + 1
    return r, pow(G, r, P), m * pow(h, r, P) % P


def file_key(m: int) -> bytes:
    """AES-256-GCM key for the vault file: HKDF-SHA256 of m, no salt, vault label."""
    info = ("ICS505|" + GROUP + "|vault").encode("utf-8")
    return HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=None,
                info=info).derive(m.to_bytes(M_BYTES, "big"))


def _aad(file_name: str, c1_hex: str, c2_hex: str) -> bytes:
    """Extra data checked by AES-GCM: ties the encrypted file to this c1, c2 and name."""
    return canonical_json(["vault", GROUP, file_name, c1_hex, c2_hex])


# ---------- founder side ----------

def build_vault(plaintext: bytes, file_name: str, m: int, c1: int, c2: int) -> dict:
    """Encrypt the file under the key from m. Returns the unsigned vault fields."""
    if len(plaintext) > MAX_FILE_BYTES:
        raise VaultError(f"file is {len(plaintext)} bytes, the limit is {MAX_FILE_BYTES}")
    c1_hex, c2_hex = format(c1, "x"), format(c2, "x")
    nonce = secrets.token_bytes(NONCE_BYTES)
    ciphertext = AESGCM(file_key(m)).encrypt(nonce, plaintext, _aad(file_name, c1_hex, c2_hex))
    return {"group": GROUP, "file_name": file_name, "c1": c1_hex, "c2": c2_hex,
            "nonce": nonce.hex(), "ciphertext": ciphertext.hex()}


def sign_vault(founder_private_key, vault: dict) -> dict:
    signed = {k: vault[k] for k in VAULT_FIELDS}
    signed["sig"] = sign(founder_private_key, {k: vault[k] for k in VAULT_FIELDS})
    return signed


# ---------- anyone with founder.pub ----------

def verify_signed_vault(data: dict, founder_public_key) -> dict:
    """Check the founder's signature, the GROUP, c1 and c2. Returns the vault with
    c1 and c2 as ints. Raises VaultError if anything is wrong."""
    if not isinstance(data, dict) or set(data) != {*VAULT_FIELDS, "sig"}:
        raise VaultError("vault: wrong fields")
    if not all(isinstance(data[k], str) for k in data):
        raise VaultError("vault: every field must be a string")
    if not verify(founder_public_key, {k: data[k] for k in VAULT_FIELDS}, data["sig"]):
        raise VaultError("vault: founder signature FAILED")
    if data["group"] != GROUP:
        raise VaultError(f"vault: group FAILED (got {data['group']}, expected {GROUP})")
    try:
        c1, c2 = int(data["c1"], 16), int(data["c2"], 16)
        bytes.fromhex(data["nonce"]), bytes.fromhex(data["ciphertext"])
    except ValueError:
        raise VaultError("vault: a value is not hex")
    if not (is_group_element(c1) and is_group_element(c2)):
        raise VaultError("vault: c1 or c2 is not a valid group element")
    return {**data, "c1": c1, "c2": c2}


def decrypt_vault_file(m: int, vault: dict) -> bytes:
    """Open the vault with m (task 2.7 rebuilds m from the decryption shares).
    Raises VaultError if m is wrong or the vault was changed."""
    c1_hex = vault["c1"] if isinstance(vault["c1"], str) else format(vault["c1"], "x")
    c2_hex = vault["c2"] if isinstance(vault["c2"], str) else format(vault["c2"], "x")
    try:
        return AESGCM(file_key(m)).decrypt(bytes.fromhex(vault["nonce"]),
                                           bytes.fromhex(vault["ciphertext"]),
                                           _aad(vault["file_name"], c1_hex, c2_hex))
    except InvalidTag:
        raise VaultError("vault: decryption FAILED (wrong m, or the vault was changed)")


# ---------- member side (P3's task 2.5 needs c1) ----------

def fetch_vault(send, recv, founder_public_key, logger) -> dict:
    """Ask the server for the vault over the channel and check the founder's signature.
    Returns the vault with c1 and c2 as ints."""
    send({"type": "get-vault"})
    reply = recv()
    if not reply or not reply.get("ok"):
        raise VaultError(f"server has no vault: {reply}")
    vault = verify_signed_vault(reply["data"], founder_public_key)
    logger.info("vault from the server: founder signature OK (sig=%s), group OK, "
                "c1=%s c2=%s file=%s", reply["data"]["sig"][:8], format(vault["c1"], "x")[:8],
                format(vault["c2"], "x")[:8], vault["file_name"])
    return vault
