"""Treasury member: signed handshake (task 1.3), encrypted channel (task 1.4),
then registration and login (tasks 1.6 - 1.8).

Run:  python -m treasury.member --name M1                          (registers, logs in both ways)
      python -m treasury.member --name M1 --login interactive
      python -m treasury.member --name M1 --login noninteractive
Weak: python -m treasury.member --name M1 --weak unsigned-handshake   (attack A1)
      python -m treasury.member --name M1 --weak no-encryption       (capture 1_plain, task 1.5)
Demo: python -m treasury.member --name M1 --cert M1.bad-signer   (or M1.bad-group, task 1.2)

After the handshake every message travels on the AES-256-GCM channel
(channel.py). send/recv are swapped for the channel's, so the code after
the handshake works the same as before.
"""
import socket
from contextlib import closing

from .certificates import load_certificate
from .cli import build_parser, parse_args
from .config import GROUP, SOCKET_TIMEOUT_SECONDS, validate_group
from .channel import open_channel
from .framing import ProtocolError, recv_frame, recv_json, send_frame, send_json
from .handshake import HandshakeError, member_handshake
from .keys import load_founder_public_key, load_own_private_key
from .logging_utils import get_logger, short
from . import login


def load_identity(name: str, logger, cert_name: str | None = None):
    """This member's own private key, its certificate and founder.pub.

    cert_name (--cert) swaps in another certificate file, only for the task 1.2 demo."""
    try:
        certificate = load_certificate(cert_name or name)
        if cert_name:
            logger.warning("DEMO: using certificate %s instead of %s's own", cert_name, name)
        return load_own_private_key(name), certificate, load_founder_public_key()
    except FileNotFoundError as exc:
        logger.error("missing key or certificate file (%s). Run first:\n"
                     "  python -m treasury.keys --name %s\n"
                     "  python -m treasury.founder certify", exc, name)
        raise SystemExit(1)


def register(send, recv, name: str, logger) -> tuple[int, int]:
    """Task 1.6: send X_M = g^x_M. x_M stays in this member's own folder."""
    x_M, X_M = login.load_or_create_login_secret(name)
    send({"type": "register", "X_M": format(X_M, "x")})
    reply = recv()
    logger.info("register: sent X_M=%s, server says %s", short(X_M), reply)
    if not reply or not reply.get("ok"):
        raise SystemExit(1)
    return x_M, X_M


def interactive_login(send, recv, x_M: int, logger) -> bool:
    """Task 1.7: R = g^k, get e, send z = k + e*x_M mod q."""
    k, R = login.make_R()
    send({"type": "login", "R": format(R, "x")})
    reply = recv()
    if not reply or "e" not in reply:
        logger.error("interactive login: no challenge from the server: %s", reply)
        return False
    e = int(reply["e"], 16)
    z = login.make_z(k, x_M, e)
    send({"type": "login-z", "z": format(z, "x")})
    ok = recv().get("ok") is True
    logger.info("interactive login: R=%s e=%s z=%s: %s", short(R), short(e), short(z), "OK" if ok else "FAILED")
    return ok


def noninteractive_login(send, recv, name: str, x_M: int, X_M: int, logger) -> bool:
    """Task 1.8: get a fresh N, send (R, z) with e = H("login", name, X_M, R, N)."""
    send({"type": "nonce-request"})
    reply = recv()
    if not reply or "N" not in reply:
        logger.error("non-interactive login: no N from the server: %s", reply)
        return False
    N = int(reply["N"], 16)
    R, z, e = login.make_noninteractive_login(name, x_M, X_M, N)
    send({"type": "login-ni", "R": format(R, "x"), "z": format(z, "x")})
    ok = recv().get("ok") is True
    logger.info("non-interactive login: N=%s R=%s e=%s z=%s: %s",
                short(N), short(R), short(e), short(z), "OK" if ok else "FAILED")
    return ok


def main() -> None:
    parser = build_parser("M1")
    parser.add_argument("--cert", default=None,
                        help="use another certificate file, e.g. M1.bad-signer (task 1.2 demo)")
    parser.add_argument("--login", choices=["interactive", "noninteractive", "both"], default="both",
                        help="how to log in after the handshake (default both)")
    args = parse_args(parser)
    validate_group()
    logger = get_logger(args.name)
    logger.info("starting: group %s, t=%d, n=%d, weak=%s", GROUP, args.t, args.n, args.weak or "none")
    if args.weak == "unsigned-handshake":
        logger.warning("WEAK unsigned-handshake: the handshake is not signed (attack A1 only)")
    if args.weak == "no-encryption":
        logger.warning("WEAK no-encryption: frames after the handshake are NOT encrypted (capture 1_plain only)")
    own_key, own_cert, founder_pub = load_identity(args.name, logger, args.cert)
    signed = args.weak != "unsigned-handshake"

    result = None
    try:
        with closing(socket.create_connection((args.host, args.port),
                                              timeout=SOCKET_TIMEOUT_SECONDS)) as sock:
            send = lambda value: send_json(sock, value)
            recv = lambda: recv_json(sock)
            logger.info("connected to %s:%d: starting handshake", args.host, args.port)
            result = member_handshake(send, recv, args.name, own_key, own_cert, founder_pub,
                                      log=logger, signed=signed)

            # Task 1.4: from here on, every frame is encrypted (x is erased inside).
            #          --weak no-encryption (task 1.5) gives a plain channel instead.
            channel = open_channel(result, "member", lambda data: send_frame(sock, data),
                                   lambda: recv_frame(sock), log=logger,
                                   encrypt=args.weak != "no-encryption")
            send, recv = channel.send, channel.recv

            # Tasks 1.6 - 1.8: register, then log in.
            x_M, X_M = register(send, recv, args.name, logger)
            if args.login in ("interactive", "both") and not interactive_login(send, recv, x_M, logger):
                raise SystemExit(1)
            if args.login in ("noninteractive", "both") and not noninteractive_login(
                    send, recv, args.name, x_M, X_M, logger):
                raise SystemExit(1)
    except HandshakeError:
        logger.error("handshake refused: connection closed")
        raise SystemExit(1)
    except (ProtocolError, OSError) as exc:
        logger.error("connection failed: %s", exc)
        raise SystemExit(1)
    finally:
        if result is not None:
            result.erase()
            logger.info("connection ended: x erased")


if __name__ == "__main__":
    main()