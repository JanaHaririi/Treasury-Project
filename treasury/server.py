"""Treasury server: signed handshake (task 1.3), the encrypted channel (task 1.4),
registration and login (tasks 1.6 - 1.8), signed requests with sequence-number
replay protection (task 1.9), the founder's commitments (task 2.2), the
vault (task 2.4), opening it with checked decryption shares (tasks 2.5 - 2.7),
ballot collection for the spending vote (task 3.3) and decrypting its total (task 3.4).

Run:  python -m treasury.server --name server
Weak: python -m treasury.server --name server --weak unsigned-handshake
      python -m treasury.server --name server --weak no-encryption
      python -m treasury.server --name server --weak no-proof
      python -m treasury.server --name server --weak unsigned-ballots
"""

import socket
import threading

from .vote_manager import vote_manager
from .certificates import load_certificate
from .cli import build_parser, member_names, parse_args
from .config import GROUP, SOCKET_TIMEOUT_SECONDS, is_group_element, validate_group
from .channel import open_channel
from .framing import ProtocolError, recv_frame, recv_json, send_frame, send_json
from .handshake import HandshakeError, server_handshake
from .keys import load_founder_public_key, load_own_private_key
from .logging_utils import get_logger, log_check, short
from .member_commitments import member_index
from . import login
from . import commitments_server
from . import vault_server
from . import opening_server
from .ballot_box import ballot_box
from . import tally_server
from .requests import verify_request


# Tasks 1.6 - 1.8: the first X_M of each member, shared by all connections.
registered = {}
registered_lock = threading.Lock()


# Task 1.9: accepted signed requests and each member's latest sequence number.
ledger = []
last_sequences = {}
ledger_lock = threading.Lock()


def handle(
    message: dict,
    name: str,
    public_key,
    pending: dict,
    logger,
    encrypted: bool = True,
    t: int = 3,
    weak=None
) -> dict:
    """Handle messages after the handshake.

    name and public_key come from the member's verified certificate.
    pending stores login state for this connection.
    """
    kind = message.get("type") if isinstance(message, dict) else None

    try:
        if kind == "register":
            return register(name, int(message["X_M"], 16), logger)

        if kind == "login":
            return login_start(name, int(message["R"], 16), pending, logger, weak)

        if kind == "login-z":
            return login_finish(name, int(message["z"], 16), pending, logger)

        if kind == "nonce-request":
            return send_nonce(name, pending, logger)

        if kind == "login-ni":
            return login_noninteractive(
                name,
                int(message["R"], 16),
                int(message["z"], 16),
                pending,
                logger
            )

        if kind == "request":
            request = message.get("request")

            # Task 3.1: validate the spending body BEFORE accepting the
            # signed request, so an invalid body cannot consume a sequence number.
            if (
                isinstance(request, dict)
                and request.get("op") == "spend"
                and not isinstance(request.get("body"), dict)
            ):
                logger.warning(
                    "spending request from %s rejected: invalid request body",
                    name
                )
                return {
                    "ok": False,
                    "type": "request-result",
                    "error": "invalid spending request body"
                }

            # Task 2.3: validate the complaint details.
            if (
                isinstance(request, dict)
                and request.get("op") == "share-complaint"
            ):
                body = request.get("body")

                try:
                    expected_index = member_index(name)
                except (ValueError, KeyError):
                    return {
                        "ok": False,
                        "type": "request-result",
                        "error": "unknown member"
                    }

                if (
                    not isinstance(body, dict)
                    or isinstance(body.get("index"), bool)
                    or not isinstance(body.get("index"), int)
                    or body.get("index") != expected_index
                    or body.get("reason") != "commitment-verification-failed"
                ):
                    logger.warning(
                        "share complaint from %s rejected: invalid complaint details",
                        name
                    )
                    return {
                        "ok": False,
                        "type": "request-result",
                        "error": "invalid share complaint"
                    }

            reply = accept_signed_request(
                request,
                name,
                public_key,
                pending,
                logger
            )

            if reply.get("ok") and isinstance(request, dict):
                if request.get("op") == "open-vault":
                    pending["open_request"] = True
                    logger.info(
                        "%s asks to open the vault (signed request seq %d)",
                        name,
                        reply["seq"]
                    )

                elif request.get("op") == "share-complaint":
                    logger.warning(
                        "SIGNED SHARE COMPLAINT: member=%s index=%d seq=%d; "
                        "reason=%s; member refused to participate",
                        name,
                        expected_index,
                        reply["seq"],
                        request["body"]["reason"]
                    )

                # Task 3.1: open a vote after the signed spending request
                # has passed signature and sequence-number verification.
                elif request.get("op") == "spend":
                    body = request["body"]
                    vote_number = vote_manager.open_vote(name, body)
                    reply["vote"] = vote_number

                    logger.info(
                        "SPENDING VOTE OPENED: vote=%d requester=%s "
                        "amount=%s reason=%s",
                        vote_number,
                        name,
                        body.get("amount"),
                        body.get("reason")
                    )

            return reply

        if kind == "decryption-share":
            return opening_server.handle_share(
                message, name, pending, t, weak, logger
            )  # task 2.6

        if kind == "tally-share":
            return tally_server.handle_tally_share(
                message, name, pending, t, weak, logger
            )  # task 3.4

    except (KeyError, TypeError, ValueError):
        logger.warning("%s from %s: bad message, rejected", kind, name)
        return {"ok": False, "error": f"bad {kind} message"}

    if kind == "get-commitments":
        return commitments_server.get_commitments_reply(name, logger)  # task 2.2

    if kind == "get-vault":
        return vault_server.get_vault_reply(name, logger)  # task 2.4

    if kind == "ballot":
        # Task 3.3: a ballot is accepted only from a logged-in member (the same
        # check the vault opening and the tally share make) and only for a vote
        # that exists and is still open.
        if not pending.get("authenticated"):
            logger.warning("ballot from %s REJECTED: not logged in", name)
            return {"ok": False, "type": "ballot-result", "error": "log in first"}

        vote = message.get("vote") if isinstance(message, dict) else None
        open_vote = (vote_manager.get_vote(vote)
                     if isinstance(vote, int) and not isinstance(vote, bool) else None)
        if open_vote is None or open_vote.get("status") != "open":
            logger.warning("ballot from %s REJECTED: vote %r is not open", name, vote)
            return {"ok": False, "type": "ballot-result", "error": "vote is not open"}

        return ballot_box.add(message, name, public_key, logger, weak=weak)  # task 3.3

    if kind == "get-tally":
        return ballot_box.tally_reply(message, name, logger)  # task 3.3 -> P3's 3.4

    if kind == "hello":
        channel = (
            "the encrypted channel"
            if encrypted
            else "a PLAIN channel (--weak no-encryption)"
        )
        return {
            "ok": True,
            "type": "hello-ack",
            "group": message.get("group"),
            "name": name,
            "message": f"handshake done; this reply came over {channel}"
        }

    return {"ok": False, "error": "unsupported message"}


def register(name: str, X_M: int, logger) -> dict:
    """Task 1.6: keep the first X_M for each name."""
    if not log_check(
        logger,
        f"register {name}",
        "1 < X_M < p and X_M^q = 1",
        is_group_element(X_M),
        X_M=X_M
    ):
        return {"ok": False, "error": "X_M is not a valid group element"}

    with registered_lock:
        is_new = name not in registered
        first = registered.setdefault(name, X_M)

    if first != X_M:
        logger.warning(
            "register %s: X_M=%s refused, keeping the first X_M=%s",
            name,
            short(X_M),
            short(first)
        )
        return {
            "ok": False,
            "error": "already registered with another X_M"
        }

    logger.info(
        "register %s: X_M=%s %s",
        name,
        short(X_M),
        "stored" if is_new else "already registered"
    )
    return {"ok": True, "type": "registered"}


def login_start(name: str, R: int, pending: dict, logger, weak=None) -> dict:
    """Task 1.7, step 2: reply with a random challenge e (4-bit under --weak short-challenge, attack A3)."""
    if name not in registered:
        return {"ok": False, "error": "register first"}

    pending["authenticated"] = False

    short_challenge = weak == "short-challenge"
    e = login.make_challenge(short=short_challenge)
    pending["R"], pending["e"] = R, e

    if short_challenge:
        logger.warning(
            "login %s: WEAK short-challenge, e has only %d bits: e=%x",
            name, login.SHORT_CHALLENGE_BITS, e
        )
    logger.info(
        "login %s: received R=%s, sent challenge e=%s",
        name,
        short(R),
        short(e)
    )
    return {"type": "challenge", "e": format(e, "x")}


def login_finish(name: str, z: int, pending: dict, logger) -> dict:
    """Task 1.7, step 4: accept if g^z = R * X_M^e mod p."""
    R = pending.pop("R", None)
    e = pending.pop("e", None)

    if R is None or e is None or name not in registered:
        pending["authenticated"] = False
        return {"ok": False, "error": "send R first"}

    ok = login.check_login(R, z, e, registered[name])
    pending["authenticated"] = ok

    log_check(
        logger,
        f"login {name}",
        "g^z = R*X^e",
        ok,
        R=R,
        e=e,
        z=z
    )
    return {"ok": ok, "type": "login-result"}


def send_nonce(name: str, pending: dict, logger) -> dict:
    """Task 1.8, step 1: a fresh random 128-bit N for this connection."""
    if name not in registered:
        return {"ok": False, "error": "register first"}

    pending["authenticated"] = False

    N = login.make_nonce()
    pending["N"] = N

    logger.info("login %s: sent fresh N=%s", name, short(N))
    return {"type": "nonce", "N": format(N, "x")}


def login_noninteractive(
    name: str,
    R: int,
    z: int,
    pending: dict,
    logger
) -> dict:
    """Task 1.8, step 3: recompute e from our N and check."""
    N = pending.pop("N", None)

    if N is None or name not in registered:
        pending["authenticated"] = False
        logger.warning(
            "login %s (non-interactive): no fresh N from this server: FAILED",
            name
        )
        return {"ok": False, "type": "login-result"}

    ok, e = login.check_noninteractive_login(
        name,
        R,
        z,
        registered[name],
        N
    )

    pending["authenticated"] = ok

    log_check(
        logger,
        f"login {name} (non-interactive)",
        "e=H(login,name,X_M,R,N), g^z = R*X^e",
        ok,
        N=N,
        R=R,
        e=e,
        z=z
    )
    return {"ok": ok, "type": "login-result"}


def accept_signed_request(
    request: dict,
    name: str,
    public_key,
    pending: dict,
    logger
) -> dict:
    """Task 1.9: verify, sequence-check and add a signed request to the ledger."""

    # A member must successfully log in on this connection first.
    if not pending.get("authenticated", False):
        logger.warning("request from %s rejected: member is not logged in", name)
        return {
            "ok": False,
            "type": "request-result",
            "error": "login required"
        }

    if not isinstance(request, dict):
        return {
            "ok": False,
            "type": "request-result",
            "error": "invalid request"
        }

    # Keep verification and sequence update together so two connections
    # cannot accept the same sequence number.
    with ledger_lock:
        last_sequence = last_sequences.get(name, 0)

        valid = verify_request(
            public_key,
            request,
            last_sequence,
            GROUP,
            name
        )

        if not valid:
            logger.warning(
                "request from %s rejected: invalid signature or sequence number",
                name
            )
            return {
                "ok": False,
                "type": "request-result",
                "error": "invalid signature or sequence number"
            }

        sequence = request["seq"]

        entry = {
            "member": name,
            "group": GROUP,
            "op": request["op"],
            "seq": sequence,
            "body": request["body"],
            "sig": request["sig"]
        }

        ledger.append(entry)
        last_sequences[name] = sequence
        ledger_index = len(ledger)

    logger.info(
        "signed request accepted: member=%s seq=%d op=%s ledger_entry=%d",
        name,
        sequence,
        request["op"],
        ledger_index
    )

    return {
        "ok": True,
        "type": "request-result",
        "seq": sequence,
        "ledger_index": ledger_index
    }


def load_identity(logger, cert_name: str | None = None):
    """The server's own private key, its certificate and founder.pub."""
    try:
        certificate = load_certificate(cert_name or "server")

        if cert_name:
            logger.warning(
                "DEMO: using certificate %s instead of the server's own",
                cert_name
            )

        return (
            load_own_private_key("server"),
            certificate,
            load_founder_public_key()
        )

    except FileNotFoundError as exc:
        logger.error(
            "missing key or certificate file (%s). Run first:\n"
            "  python -m treasury.keys --name server   (and M1..M5)\n"
            "  python -m treasury.founder certify",
            exc
        )
        raise SystemExit(1)


def serve_connection(conn, address, identity, args, logger) -> None:
    own_key, own_cert, founder_pub = identity
    signed = args.weak != "unsigned-handshake"
    result = None

    with conn:
        conn.settimeout(SOCKET_TIMEOUT_SECONDS)

        send = lambda value: send_json(conn, value)
        recv = lambda: recv_json(conn)

        try:
            # Task 2.2: the founder uploads its signed commitments (no handshake:
            # they are public and the founder's signature protects them).
            first = recv_json(conn)
            if first is None:
                return

            if isinstance(first, dict) and first.get("type") == "upload-commitments":
                send_json(
                    conn,
                    commitments_server.handle_upload(first, founder_pub, logger)
                )
                return

            # Task 2.4: the founder uploads its signed vault (c1, c2 and the encrypted
            # file) the same way: public values, protected by the founder's signature.
            if isinstance(first, dict) and first.get("type") == "upload-vault":
                send_json(
                    conn,
                    vault_server.handle_upload(first, founder_pub, logger)
                )
                return

            waiting = [first]
            recv = lambda: waiting.pop() if waiting else recv_json(conn)

            logger.info("connection from %s: starting handshake", address)

            result = server_handshake(
                send,
                recv,
                own_key,
                own_cert,
                founder_pub,
                log=logger,
                signed=signed,
                member_names=member_names(args.n)
            )

            # Task 1.4: encrypted channel after the handshake.
            channel = open_channel(
                result,
                "server",
                lambda data: send_frame(conn, data),
                lambda: recv_frame(conn),
                log=logger,
                encrypt=args.weak != "no-encryption"
            )

            send, recv = channel.send, channel.recv

            # Login state belongs to this connection.
            pending = {"authenticated": False}

            while True:
                message = recv()

                if message is None:
                    logger.info("%s closed the connection", result.member_name)
                    break

                logger.info(
                    "message from %s: %s",
                    result.member_name,
                    message
                )

                response = handle(
                    message,
                    result.member_name,
                    result.peer_public_key,
                    pending,
                    logger,
                    encrypted=args.weak != "no-encryption",
                    t=getattr(args, "t", 3),
                    weak=args.weak
                )

                send(response)

        except HandshakeError:
            pass  # Already logged by the handshake; close the connection.

        except (ProtocolError, OSError) as exc:
            logger.warning(
                "connection from %s closed: %s",
                address,
                exc
            )

        except Exception as exc:
            logger.exception(
                "connection from %s failed: %s",
                address,
                exc
            )

        finally:
            if result is not None:
                result.erase()
                logger.info(
                    "connection with %s ended: y erased",
                    result.member_name
                )


def main() -> None:
    parser = build_parser("server")
    parser.add_argument(
        "--cert",
        default=None,
        help="use another certificate file, e.g. M1.bad-signer (task 1.2 demo)"
    )

    args = parse_args(parser)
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

    if args.weak == "no-proof":
        logger.warning(
            "WEAK no-proof: decryption shares are accepted without checking a proof "
            "(attack A5 only)"
        )

    if args.weak == "short-challenge":
        logger.warning(
            "WEAK short-challenge: the interactive login uses a %d-bit challenge "
            "(attack A3 only)", login.SHORT_CHALLENGE_BITS
        )

    if args.weak == "unsigned-ballots":
        logger.warning(
            "WEAK unsigned-ballots: ballots are accepted without checking their "
            "signature (attack A7 only)"
        )

    identity = load_identity(logger, args.cert)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((args.host, args.port))
        listener.listen()
        listener.settimeout(1.0)

        logger.info("listening on %s:%d", args.host, args.port)

        try:
            while True:
                try:
                    conn, address = listener.accept()
                except socket.timeout:
                    continue

                threading.Thread(
                    target=serve_connection,
                    args=(conn, address, identity, args, logger),
                    daemon=True
                ).start()

        except KeyboardInterrupt:
            logger.info("server stopped")


if __name__ == "__main__":
    main()