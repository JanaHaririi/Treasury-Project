"""Task 2.4 (Person 2): the server keeps the founder's signed vault.

- The founder uploads it once:  python -m treasury.founder_vault
  The server accepts it only if the founder's signature verifies (founder.pub),
  and keeps it in its own file runtime/data/server/vault.json.
- A member asks for it after the handshake with {"type": "get-vault"}
  (it needs c1 to make its decryption share, task 2.5).
- Task 2.7: once t decryption shares are accepted (P3's proof check, task 2.6),
  the server calls open_vault(accepted, t, logger): it rebuilds m from the
  shares, derives the file key and decrypts the vault.
The vault is public (c1, c2 and the encrypted file), so no secret is stored here.
"""
import hashlib
import json
import threading
from pathlib import Path

from .config import DATA_DIR, P, Q
from .logging_utils import short
from .opening import combine_decryption_shares
from .vault import VaultError, decrypt_vault_file, verify_signed_vault

_lock = threading.Lock()
_stored = None


def server_vault_file():
    return DATA_DIR / "server" / "vault.json"


def handle_upload(message: dict, founder_public_key, logger) -> dict:
    """The founder's {"type": "upload-vault", "data": {...signed vault...}}."""
    global _stored
    data = message.get("data") if isinstance(message, dict) else None
    try:
        vault = verify_signed_vault(data, founder_public_key)
    except VaultError as exc:
        logger.warning("upload of the vault REJECTED: %s", exc)
        return {"ok": False, "error": str(exc)}
    path = server_vault_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    with _lock:
        replaced = _stored is not None or path.exists()
        _stored = data
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    logger.info("vault from the founder: founder signature OK (sig=%s), group OK, "
                "c1=%s c2=%s (both valid group elements), file=%s (%d encrypted bytes), "
                "stored in %s%s", data["sig"][:8], data["c1"][:8], data["c2"][:8],
                vault["file_name"], len(data["ciphertext"]) // 2, path,
                " (replaces the previous vault)" if replaced else "")
    return {"ok": True, "type": "vault-stored", "file_name": vault["file_name"]}


def load_stored():
    """The stored signed vault, or None if the founder has not uploaded it yet."""
    global _stored
    with _lock:
        if _stored is None and server_vault_file().exists():
            _stored = json.loads(server_vault_file().read_text(encoding="utf-8"))
        return _stored


def get_vault_reply(name: str, logger) -> dict:
    """A member's {"type": "get-vault"}: send the founder-signed vault."""
    data = load_stored()
    if data is None:
        logger.warning("vault requested by %s: none uploaded yet", name)
        return {"ok": False, "error": "no vault yet: run python -m treasury.founder_vault"}
    logger.info("vault sent to %s: c1=%s c2=%s file=%s, founder sig=%s",
                name, data["c1"][:8], data["c2"][:8], data["file_name"], data["sig"][:8])
    return {"ok": True, "type": "vault", "data": data}


# ---------------------------------------------------------------------------
# Task 2.7 (P2): combine the accepted decryption shares and open the vault
# ---------------------------------------------------------------------------

def opened_dir() -> Path:
    return DATA_DIR / "server" / "opened"


def open_vault(accepted: dict, t: int, logger) -> bytes | None:
    """Rebuild m from the accepted shares {i: d_i} and decrypt the vault.

    Call it with the ACCEPTED shares only: in the secure version, the d_i whose
    proof passed (task 2.6); with --weak no-proof, every d_i received.
    Returns the file bytes, or None if the vault did not open.
    m and the file key are never logged.
    """
    data = load_stored()
    if data is None:
        logger.warning("open vault: no vault uploaded yet")
        return None
    names = ", ".join(f"M{i}" for i in sorted(accepted))
    try:
        result = combine_decryption_shares(accepted, int(data["c2"], 16), t, P, Q)
    except ValueError as exc:
        logger.warning("open vault with %s: NOT opened: %s", names or "nobody", exc)
        return None

    S = "{" + ", ".join(str(i) for i in result.S) + "}"
    lambdas = " ".join(f"lambda{i}={short(lam)}" for i, lam in result.lambdas.items())
    logger.info("open vault: S=%s, %s (lambda_i = product of j*(j-i)^-1 mod q)", S, lambdas)
    logger.info("open vault: D = product of d_i^lambda_i mod p = %s, m = c2 * D^-1 mod p "
                "(m not logged)", short(result.D))
    try:
        plaintext = decrypt_vault_file(result.m, data)
    except VaultError:
        logger.warning("open vault with S=%s: file key = HKDF(m), AES-GCM decryption FAILED: "
                       "m is wrong, so at least one d_i is wrong, but nothing shows which one", S)
        return None
    finally:
        del result

    path = opened_dir() / Path(data["file_name"]).name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plaintext)
    logger.info("open vault with S=%s: file key = HKDF(m), AES-GCM decryption OK: %s "
                "(%d bytes, SHA-256=%s) written to %s; m erased", S, data["file_name"],
                len(plaintext), hashlib.sha256(plaintext).hexdigest()[:8], path)
    return plaintext
