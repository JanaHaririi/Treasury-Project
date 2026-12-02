"""Task 2.2 (Person 1): the founder uploads the signed commitments to the server.

Run (server running, after "python -m treasury.founder_shares"):
    python -m treasury.founder_upload

The founder has no member certificate, so it does not do the member handshake.
That is safe here: the commitments are public, and the server accepts them only
if the founder's ECDSA signature on them verifies.
"""
import socket
from contextlib import closing

from .cli import build_parser, parse_args
from .config import GROUP, SOCKET_TIMEOUT_SECONDS, validate_group
from .framing import recv_json, send_json
from .logging_utils import get_logger
from .signed_commitments import commitments_file, load_signed_commitments

FOUNDER = "founder"


def main() -> None:
    args = parse_args(build_parser(FOUNDER))
    validate_group()
    log = get_logger(FOUNDER)
    if not commitments_file().exists():
        log.error("no commitments yet. First run: python -m treasury.founder_shares")
        raise SystemExit(1)
    data = load_signed_commitments()
    log.info("uploading signed commitments to %s:%d: group %s, t=%d, C0=%s, sig=%s",
             args.host, args.port, GROUP, data["t"], data["commitments"][0][:8], data["sig"][:8])
    try:
        with closing(socket.create_connection((args.host, args.port),
                                              timeout=SOCKET_TIMEOUT_SECONDS)) as sock:
            send_json(sock, {"type": "upload-commitments", "data": data})
            reply = recv_json(sock)
    except OSError as exc:
        log.error("could not reach the server (is it running?): %s", exc)
        raise SystemExit(1)
    if not reply or not reply.get("ok"):
        log.error("server refused the commitments: %s", reply)
        raise SystemExit(1)
    log.info("server stored the commitments: %s", reply)


if __name__ == "__main__":
    main()