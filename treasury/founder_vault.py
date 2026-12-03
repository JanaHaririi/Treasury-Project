"""Task 2.4 (Person 2): the founder creates the vault and uploads it to the server.

Run (server running, after "python -m treasury.founder_shares" and "... founder_upload"):
    python -m treasury.founder_vault                       (locks treasure.txt)
    python -m treasury.founder_vault --file other.pdf      (any file up to 1 MiB)

Steps:
    h = C0 from the founder-signed commitments (task 2.2)
    u random, m = g^u mod p
    r random, c1 = g^r, c2 = m * h^r mod p
    file key = HKDF(m), the file is encrypted with AES-256-GCM
    c1, c2 and the encrypted file are signed and uploaded to the server
    u, r, m and the file key are erased (s and a_j were already erased by founder_shares)
"""
import hashlib
import socket
from contextlib import closing
from pathlib import Path

from .cli import build_parser, parse_args
from .commitments import vault_public_key
from .config import GROUP, SOCKET_TIMEOUT_SECONDS, validate_group
from .framing import ProtocolError, recv_json, send_json
from .keys import load_founder_public_key, load_private_key, private_key_file
from .logging_utils import get_logger, short
from .signed_commitments import commitments_file, load_signed_commitments, verify_signed_commitments
from .vault import VaultError, build_vault, encrypt_m, make_m, sign_vault

FOUNDER = "founder"


def main() -> None:
    parser = build_parser(FOUNDER)
    parser.add_argument("--file", default="treasure.txt", help="file to lock in the vault")
    args = parse_args(parser)
    validate_group()
    log = get_logger(FOUNDER)
    log.info("task 2.4: vault creation, group %s, file %s", GROUP, args.file)

    # What the founder needs: its key, the signed commitments (for h) and the file.
    if not private_key_file(FOUNDER).exists():
        log.error("no founder key yet. First run: python -m treasury.founder certify")
        raise SystemExit(1)
    if not commitments_file().exists():
        log.error("no commitments yet. First run: python -m treasury.founder_shares")
        raise SystemExit(1)
    path = Path(args.file)
    if not path.is_file():
        log.error("file %s not found: give one with --file <path>", path)
        raise SystemExit(1)
    founder_key = load_private_key(private_key_file(FOUNDER))
    try:
        commitments = verify_signed_commitments(load_signed_commitments(), load_founder_public_key())
    except ValueError as exc:
        log.error("commitments file is not valid: %s", exc)
        raise SystemExit(1)
    h = vault_public_key(commitments)
    plaintext = path.read_bytes()
    log.info("vault public key h = C0 = %s (founder signature on the commitments OK)", short(h))
    log.info("file %s: %d bytes, SHA-256=%s", path.name, len(plaintext),
             hashlib.sha256(plaintext).hexdigest()[:8])

    try:
        with closing(socket.create_connection((args.host, args.port),
                                              timeout=SOCKET_TIMEOUT_SECONDS)) as sock:
            # m = g^u, then ElGamal: c1 = g^r, c2 = m * h^r.
            u, m = make_m()
            log.info("picked random u in Z_q, m = g^u mod p (u and m not logged: secret)")
            r, c1, c2 = encrypt_m(m, h)
            log.info("picked fresh r: c1 = g^r = %s, c2 = m * h^r = %s", short(c1), short(c2))

            # File key = HKDF(m), then AES-256-GCM.
            vault = build_vault(plaintext, path.name, m, c1, c2)
            log.info("file key = HKDF-SHA256(m, info=ICS505|%s|vault) (not logged); "
                     "AES-256-GCM nonce=%s ciphertext=%s (%d bytes)", GROUP, vault["nonce"][:8],
                     vault["ciphertext"][:8], len(vault["ciphertext"]) // 2)

            # Erase every secret value as soon as the vault exists.
            del u, r, m
            log.info("u, r, m and the file key erased; s and a_j were already erased by "
                     "founder_shares: no file and no program holds them")

            signed = sign_vault(founder_key, vault)
            log.info("vault signed by the founder (sig=%s), uploading to %s:%d",
                     signed["sig"][:8], args.host, args.port)
            send_json(sock, {"type": "upload-vault", "data": signed})
            reply = recv_json(sock)
    except VaultError as exc:
        log.error("vault not created: %s", exc)
        raise SystemExit(1)
    except (OSError, ProtocolError) as exc:
        log.error("could not reach the server (is it running?): %s", exc)
        raise SystemExit(1)
    if not reply or not reply.get("ok"):
        log.error("server refused the vault: %s", reply)
        raise SystemExit(1)
    log.info("server stored the vault: %s", reply)


if __name__ == "__main__":
    main()
