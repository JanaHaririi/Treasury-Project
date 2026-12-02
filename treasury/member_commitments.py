"""Task 2.2 (Person 1): a member gets the founder's commitments from the server,
checks the founder's signature, and computes h and its own h_i.

Run (server running, commitments uploaded):
    python -m treasury.member_commitments --name M1

Other tasks call fetch_commitments(send, recv, founder_public_key, logger) on
their own channel to get [C0, C1, ...]; then
    h   = vault_public_key(commitments)              (commitments.py)
    h_i = verification_key(commitments, i, P, Q)     (commitments.py)
"""
import socket
from contextlib import closing

from .channel import open_channel
from .cli import build_parser, parse_args
from .commitments import vault_public_key, verification_key
from .config import GROUP, P, Q, SOCKET_TIMEOUT_SECONDS, validate_group
from .framing import ProtocolError, recv_frame, recv_json, send_frame, send_json
from .handshake import HandshakeError, member_handshake
from .logging_utils import get_logger
from .member import load_identity
from .signed_commitments import verify_signed_commitments


def short(value: int) -> str:
    return format(value, "x")[:8]


def member_index(name: str) -> int:
    """M1 -> 1, M2 -> 2, ..."""
    return int(name[1:])


def fetch_commitments(send, recv, founder_public_key, logger) -> list[int]:
    """Ask the server for the commitments and check the founder's signature on them."""
    send({"type": "get-commitments"})
    reply = recv()
    if not reply or not reply.get("ok"):
        raise ValueError(f"server has no commitments: {reply}")
    commitments = verify_signed_commitments(reply["data"], founder_public_key)
    logger.info("commitments from the server: founder signature OK (sig=%s), group OK, t=%d",
                reply["data"]["sig"][:8], len(commitments))
    return commitments


def main() -> None:
    args = parse_args(build_parser("M1"))
    validate_group()
    logger = get_logger(args.name)
    own_key, own_cert, founder_pub = load_identity(args.name, logger)
    result = None
    try:
        with closing(socket.create_connection((args.host, args.port),
                                              timeout=SOCKET_TIMEOUT_SECONDS)) as sock:
            result = member_handshake(lambda v: send_json(sock, v), lambda: recv_json(sock),
                                      args.name, own_key, own_cert, founder_pub, log=logger)
            channel = open_channel(result, "member", lambda data: send_frame(sock, data),
                                   lambda: recv_frame(sock), log=logger)
            commitments = fetch_commitments(channel.send, channel.recv, founder_pub, logger)
    except HandshakeError:
        logger.error("handshake refused: connection closed")
        raise SystemExit(1)
    except (ProtocolError, OSError, ValueError) as exc:
        logger.error("getting the commitments FAILED: %s", exc)
        raise SystemExit(1)
    finally:
        if result is not None:
            result.erase()

    i = member_index(args.name)
    for j, C in enumerate(commitments):
        logger.info("C%d = %s", j, short(C))
    logger.info("vault public key h = C0 = %s", short(vault_public_key(commitments)))
    logger.info("my verification key h%d = C0 * C1^%d * C2^%d ... mod p = %s",
                i, i, i * i, short(verification_key(commitments, i, P, Q)))


if __name__ == "__main__":
    main()