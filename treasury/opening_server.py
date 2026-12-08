"""Tasks 2.5 and 2.6 (Person 3): the server side of opening the vault.

1. A member sends a signed request {"op": "open-vault"} (task 1.9 format).
2. Every member that agrees (logged in, signed request accepted on this connection)
   sends {"type": "decryption-share", "d": ..., "T1": ..., "T2": ..., "z": ...}.
3. Task 2.6: the server checks the proof with its own h_i (from the founder's
   commitments) and c1 (from the founder's vault), and logs the accept or reject.
4. When t shares are accepted, P2's open_vault (task 2.7) rebuilds m and opens the vault.

i is taken from the member's certificate (M3 -> 3), never from the message.
With --weak no-proof (attack A5) every d_i is accepted without a proof.
"""
import threading

from .commitments import commitments_from_hex, verification_key
from .config import P, Q
from .logging_utils import short
from .opening import proof_hash, verify_decryption_share
from . import commitments_server
from . import vault_server

_lock = threading.Lock()
accepted = {}  # i -> d_i for the opening in progress


def member_index(name: str) -> int:
    """M1 -> 1, M2 -> 2, ..."""
    return int(name[1:])


def check_share(message: dict, name: str, i: int, c1: int, h_i: int, weak, logger) -> int | None:
    """Task 2.6: return d_i if its proof is correct, else None. Logs the accept or reject.

    Used for the vault (c1 from the vault) and for the vote total (c1 = C1, task 3.4).
    With --weak no-proof every d_i is accepted without a proof (attack A5).
    """
    d = int(message["d"], 16)
    if weak == "no-proof":
        logger.warning("decryption share from %s: d%d=%s accepted WITHOUT a proof (WEAK no-proof)",
                       name, i, short(d))
        return d
    T1, T2, z = int(message["T1"], 16), int(message["T2"], 16), int(message["z"], 16)
    ok = verify_decryption_share(i, c1, h_i, d, T1, T2, z)
    line = (f"decryption share from {name}: d{i}={short(d)} T1={short(T1)} T2={short(T2)} "
            f"e={short(proof_hash(i, c1, h_i, d, T1, T2))} z={short(z)} h{i}={short(h_i)} "
            f"g^z = T1*h{i}^e and c1^z = T2*d{i}^e:")
    if not ok:
        logger.warning("%s FAILED, %s rejected", line, name)
        return None
    logger.info("%s OK, accepted", line)
    return d


def handle_share(message: dict, name: str, pending: dict, t: int, weak, logger) -> dict:
    """A member's decryption share. Accept it only if its proof is correct (task 2.6)."""
    if not pending.get("authenticated"):
        return {"ok": False, "type": "share-result", "error": "log in first"}
    if not pending.get("open_request"):
        return {"ok": False, "type": "share-result", "error": "send a signed open-vault request first"}
    commitments_data = commitments_server.load_stored()
    vault = vault_server.load_stored()
    if commitments_data is None or vault is None:
        return {"ok": False, "type": "share-result", "error": "no commitments or vault on the server yet"}

    i = member_index(name)
    c1 = int(vault["c1"], 16)
    h_i = verification_key(commitments_from_hex(commitments_data["commitments"]), i, P, Q)
    d = check_share(message, name, i, c1, h_i, weak, logger)
    if d is None:
        return {"ok": False, "type": "share-result", "error": "proof FAILED: decryption share rejected"}

    with _lock:
        accepted[i] = d
        names = ", ".join(f"M{j}" for j in sorted(accepted))
        ready = dict(accepted) if len(accepted) >= t else None
        if ready:
            accepted.clear()  # the next opening starts from nothing
    if ready is None:
        logger.info("accepted decryption shares: %s (%d of t=%d)", names, len(accepted), t)
        return {"ok": True, "type": "share-result", "opened": False, "accepted": names, "needed": t}

    logger.info("accepted decryption shares: %s (t=%d reached): opening the vault", names, t)
    plaintext = vault_server.open_vault(ready, t, logger)  # task 2.7 (P2)
    return {"ok": True, "type": "share-result", "opened": plaintext is not None, "accepted": names}
