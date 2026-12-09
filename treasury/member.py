"""Treasury member: signed handshake, encrypted channel, registration,
login and signed requests, and opening the vault (task 2.5).

Open the vault: python -m treasury.member --name M1 --open-vault
A5 demo:        python -m treasury.member --name M3 --open-vault --cheat
Ballot:         python -m treasury.member --name M1 --ballot 1 --vote yes   (task 3.2)
Vote total:     python -m treasury.member --name M1 --decrypt-vote 1   (task 3.4)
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
from .requests import sign_request


def load_identity(name: str, logger, cert_name: str | None = None):
    """Load this member's private key, certificate and founder.pub."""
    try:
        certificate = load_certificate(cert_name or name)

        if cert_name:
            logger.warning(
                "DEMO: using certificate %s instead of %s's own",
                cert_name,
                name
            )

        return (
            load_own_private_key(name),
            certificate,
            load_founder_public_key()
        )

    except FileNotFoundError as exc:
        logger.error(
            "missing key or certificate file (%s). Run first:\n"
            "  python -m treasury.keys --name %s\n"
            "  python -m treasury.founder certify",
            exc,
            name
        )
        raise SystemExit(1)


def register(send, recv, name: str, logger) -> tuple[int, int]:
    """Task 1.6: send X_M = g^x_M."""
    x_M, X_M = login.load_or_create_login_secret(name)

    # X_M is public; publish it next to the other public values so that programs
    # which may know a member's public key (including the A3 attacker) can read it
    # without ever touching the private x_M.
    login.publish_login_key(name, X_M)

    send({"type": "register", "X_M": format(X_M, "x")})
    reply = recv()

    logger.info(
        "register: sent X_M=%s, server says %s",
        short(X_M),
        reply
    )

    if not reply or not reply.get("ok"):
        raise SystemExit(1)

    return x_M, X_M


def interactive_login(send, recv, x_M: int, logger) -> bool:
    """Task 1.7: interactive login."""
    k, R = login.make_R()

    send({"type": "login", "R": format(R, "x")})
    reply = recv()

    if not reply or "e" not in reply:
        logger.error(
            "interactive login: no challenge from the server: %s",
            reply
        )
        return False

    e = int(reply["e"], 16)
    z = login.make_z(k, x_M, e)

    send({"type": "login-z", "z": format(z, "x")})
    reply = recv()
    ok = reply is not None and reply.get("ok") is True

    logger.info(
        "interactive login: R=%s e=%s z=%s: %s",
        short(R),
        short(e),
        short(z),
        "OK" if ok else "FAILED"
    )

    return ok


def noninteractive_login(
    send,
    recv,
    name: str,
    x_M: int,
    X_M: int,
    logger
) -> bool:
    """Task 1.8: non-interactive login."""
    send({"type": "nonce-request"})
    reply = recv()

    if not reply or "N" not in reply:
        logger.error(
            "non-interactive login: no N from the server: %s",
            reply
        )
        return False

    N = int(reply["N"], 16)

    R, z, e = login.make_noninteractive_login(
        name,
        x_M,
        X_M,
        N
    )

    send({
        "type": "login-ni",
        "R": format(R, "x"),
        "z": format(z, "x")
    })

    reply = recv()
    ok = reply is not None and reply.get("ok") is True

    logger.info(
        "non-interactive login: N=%s R=%s e=%s z=%s: %s",
        short(N),
        short(R),
        short(e),
        short(z),
        "OK" if ok else "FAILED"
    )

    return ok


def send_signed_request(send, recv, private_key, name: str, logger) -> bool:
    """Task 1.9: sign and send a request after successful login."""
    # Imported here (not at module top) to avoid an import cycle:
    # member_opening -> member_commitments -> member.
    from .member_opening import next_seq

    # Task 1.9: a strictly increasing sequence number, persisted in seq.json and
    # shared with the member's other signed requests, so a request is never
    # replayable. (It used to be hard-coded to 1, which the server would reject
    # on the second request.)
    seq = next_seq(name)
    op = "spend"
    body = {
        "amount": 50,
        "reason": "pizza"
    }

    request = sign_request(
        private_key,
        GROUP,
        name,
        seq,
        op,
        body
    )

    send({
        "type": "request",
        "request": request
    })

    reply = recv()

    if not reply or not reply.get("ok"):
        logger.error("signed request rejected by server: %s", reply)
        return False

    logger.info(
        "signed request accepted: seq=%d op=%s response=%s",
        seq,
        op,
        reply
    )

    return True


def main() -> None:
    parser = build_parser("M1")

    parser.add_argument(
        "--cert",
        default=None,
        help="use another certificate file, e.g. M1.bad-signer (task 1.2 demo)"
    )

    parser.add_argument(
        "--login",
        choices=["interactive", "noninteractive", "both"],
        default="both",
        help="how to log in after the handshake (default both)"
    )

    parser.add_argument(
        "--open-vault",
        action="store_true",
        help="task 2.5: after login, ask to open the vault and send my decryption share"
    )

    parser.add_argument(
        "--ballot",
        type=int,
        metavar="N",
        help="task 3.2: after login, send my encrypted, signed ballot for vote N (needs --vote)"
    )

    parser.add_argument(
        "--vote",
        choices=["yes", "no"],
        help="task 3.2: my vote for --ballot N (yes = 1, no = 0)"
    )

    parser.add_argument(
        "--decrypt-vote",
        type=int,
        metavar="N",
        help="task 3.4: after login, send my decryption share for the total of vote N"
    )

    parser.add_argument(
        "--cheat",
        action="store_true",
        help="attack A5: send d_i * g instead of d_i (use with --open-vault)"
    )

    args = parse_args(parser)

    if (args.ballot is None) != (args.vote is None):
        parser.error("--ballot N and --vote yes|no go together")

    validate_group()

    logger = get_logger(args.name)

    logger.info(
        "starting: group %s, t=%d, n=%d, weak=%s",
        GROUP,
        args.t,
        args.n,
        args.weak or "none"
    )

    if args.weak == "unsigned-handshake":
        logger.warning(
            "WEAK unsigned-handshake: the handshake is not signed (attack A1 only)"
        )

    if args.weak == "no-encryption":
        logger.warning(
            "WEAK no-encryption: frames after the handshake are NOT encrypted "
            "(capture 1_plain only)"
        )

    own_key, own_cert, founder_pub = load_identity(
        args.name,
        logger,
        args.cert
    )

    signed = args.weak != "unsigned-handshake"

    result = None

    try:
        with closing(
            socket.create_connection(
                (args.host, args.port),
                timeout=SOCKET_TIMEOUT_SECONDS
            )
        ) as sock:

            send = lambda value: send_json(sock, value)
            recv = lambda: recv_json(sock)

            logger.info(
                "connected to %s:%d: starting handshake",
                args.host,
                args.port
            )

            result = member_handshake(
                send,
                recv,
                args.name,
                own_key,
                own_cert,
                founder_pub,
                log=logger,
                signed=signed
            )

            # Task 1.4: open the encrypted channel.
            channel = open_channel(
                result,
                "member",
                lambda data: send_frame(sock, data),
                lambda: recv_frame(sock),
                log=logger,
                encrypt=args.weak != "no-encryption"
            )

            send, recv = channel.send, channel.recv

            # Tasks 1.6 - 1.8: registration and login.
            x_M, X_M = register(send, recv, args.name, logger)

            if (
                args.login in ("interactive", "both")
                and not interactive_login(send, recv, x_M, logger)
            ):
                raise SystemExit(1)

            if (
                args.login in ("noninteractive", "both")
                and not noninteractive_login(
                    send,
                    recv,
                    args.name,
                    x_M,
                    X_M,
                    logger
                )
            ):
                raise SystemExit(1)

            # Task 2.5: open the vault instead of the example request.
            # (imported here: member_opening imports member_commitments, which imports this file)
            if args.open_vault:
                from .member_opening import open_vault
                if not open_vault(send, recv, own_key, founder_pub, args.name, logger,
                                  weak=args.weak, cheat=args.cheat):
                    raise SystemExit(1)

            # Task 3.2: cast an encrypted, signed ballot.
            elif args.ballot is not None:
                from .member_ballot import cast_ballot
                if not cast_ballot(send, recv, own_key, founder_pub, args.name,
                                   args.ballot, 1 if args.vote == "yes" else 0, logger):
                    raise SystemExit(1)

            # Task 3.4: decrypt a vote's total.
            elif args.decrypt_vote is not None:
                from .member_opening import decrypt_total
                if not decrypt_total(send, recv, founder_pub, args.name, args.decrypt_vote,
                                     logger, weak=args.weak):
                    raise SystemExit(1)

            # Task 1.9: send a signed request after login.
            elif not send_signed_request(
                send,
                recv,
                own_key,
                args.name,
                logger
            ):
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