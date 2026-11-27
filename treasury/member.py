"""Treasury member: signed handshake (task 1.3), encrypted channel (task 1.4), then a hello message.

Run:  python -m treasury.member --name M1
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
from .logging_utils import get_logger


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


def main() -> None:
    parser = build_parser("M1")
    parser.add_argument("--cert", default=None,
                        help="use another certificate file, e.g. M1.bad-signer (task 1.2 demo)")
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

            message = {"type": "hello", "group": GROUP, "name": args.name}
            send(message)
            logger.info("sent %s", message)
            logger.info("server response: %s", recv())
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