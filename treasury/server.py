"""Treasury server: signed handshake (task 1.3), the encrypted channel (task 1.4),
then registration and login (tasks 1.6 - 1.8), and the founder's commitments (task 2.2).

Run:  python -m treasury.server --name server
Weak: python -m treasury.server --name server --weak unsigned-handshake   (attack A1)
      python -m treasury.server --name server --weak no-encryption       (capture 1_plain, task 1.5)
Demo: python -m treasury.server --name server --cert M2   (wrong-name certificate, task 1.2)

After the handshake every message travels on the AES-256-GCM channel
(channel.py). send/recv are swapped for the channel's, so the message loop
below works the same as before.
"""
import socket
import threading

from .certificates import load_certificate
from .cli import build_parser, member_names, parse_args
from .config import GROUP, SOCKET_TIMEOUT_SECONDS, is_group_element, validate_group
from .channel import open_channel
from .framing import ProtocolError, recv_frame, recv_json, send_frame, send_json
from .handshake import HandshakeError, server_handshake
from .keys import load_founder_public_key, load_own_private_key
from .logging_utils import get_logger, log_check, short
from . import login
from . import commitments_server


# Tasks 1.6 - 1.8: the first X_M of each member, shared by all connections.
registered = {}
registered_lock = threading.Lock()


def handle(message: dict, name: str, pending: dict, logger, encrypted: bool = True) -> dict:
    """Messages after the handshake. name comes from the member's certificate.

    pending holds this connection's login in progress: R and e (interactive), N (non-interactive).
    """
    kind = message.get("type") if isinstance(message, dict) else None
    try:
        if kind == "register":
            return register(name, int(message["X_M"], 16), logger)
        if kind == "login":
            return login_start(name, int(message["R"], 16), pending, logger)
        if kind == "login-z":
            return login_finish(name, int(message["z"], 16), pending, logger)
        if kind == "nonce-request":
            return send_nonce(name, pending, logger)
        if kind == "login-ni":
            return login_noninteractive(name, int(message["R"], 16), int(message["z"], 16), pending, logger)
    except (KeyError, TypeError, ValueError):
        logger.warning("%s from %s: bad message, rejected", kind, name)
        return {"ok": False, "error": f"bad {kind} message"}
    if kind == "get-commitments":
        return commitments_server.get_commitments_reply(name, logger)  # task 2.2
    if kind == "hello":
        channel = "the encrypted channel" if encrypted else "a PLAIN channel (--weak no-encryption)"
        return {"ok": True, "type": "hello-ack", "group": message.get("group"),
                "name": name, "message": f"handshake done; this reply came over {channel}"}
    return {"ok": False, "error": "unsupported message"}


def register(name: str, X_M: int, logger) -> dict:
    """Task 1.6: keep the first X_M for each name."""
    if not log_check(logger, f"register {name}", "1 < X_M < p and X_M^q = 1", is_group_element(X_M), X_M=X_M):
        return {"ok": False, "error": "X_M is not a valid group element"}
    with registered_lock:
        is_new = name not in registered
        first = registered.setdefault(name, X_M)
    if first != X_M:
        logger.warning("register %s: X_M=%s refused, keeping the first X_M=%s", name, short(X_M), short(first))
        return {"ok": False, "error": "already registered with another X_M"}
    logger.info("register %s: X_M=%s %s", name, short(X_M), "stored" if is_new else "already registered")
    return {"ok": True, "type": "registered"}


def login_start(name: str, R: int, pending: dict, logger) -> dict:
    """Task 1.7, step 2: reply with a random 128-bit challenge e."""
    if name not in registered:
        return {"ok": False, "error": "register first"}
    e = login.make_challenge()
    pending["R"], pending["e"] = R, e
    logger.info("login %s: received R=%s, sent challenge e=%s", name, short(R), short(e))
    return {"type": "challenge", "e": format(e, "x")}


def login_finish(name: str, z: int, pending: dict, logger) -> dict:
    """Task 1.7, step 4: accept if g^z = R * X_M^e mod p. One z per challenge."""
    R, e = pending.pop("R", None), pending.pop("e", None)
    if R is None:
        return {"ok": False, "error": "send R first"}
    ok = login.check_login(R, z, e, registered[name])
    log_check(logger, f"login {name}", "g^z = R*X^e", ok, R=R, e=e, z=z)
    return {"ok": ok, "type": "login-result"}


def send_nonce(name: str, pending: dict, logger) -> dict:
    """Task 1.8, step 1: a fresh random 128-bit N for this connection."""
    if name not in registered:
        return {"ok": False, "error": "register first"}
    N = login.make_nonce()
    pending["N"] = N
    logger.info("login %s: sent fresh N=%s", name, short(N))
    return {"type": "nonce", "N": format(N, "x")}


def login_noninteractive(name: str, R: int, z: int, pending: dict, logger) -> dict:
    """Task 1.8, step 3: recompute e from our N and check. N is removed, so it is accepted only once."""
    N = pending.pop("N", None)
    if N is None or name not in registered:
        logger.warning("login %s (non-interactive): no fresh N from this server: FAILED", name)
        return {"ok": False, "type": "login-result"}
    ok, e = login.check_noninteractive_login(name, R, z, registered[name], N)
    log_check(logger, f"login {name} (non-interactive)", "e=H(login,name,X_M,R,N), g^z = R*X^e", ok,
              N=N, R=R, e=e, z=z)
    return {"ok": ok, "type": "login-result"}


def load_identity(logger, cert_name: str | None = None):
    """The server's own private key, its certificate and founder.pub.

    cert_name (--cert) swaps in another certificate file, only for the task 1.2 demo."""
    try:
        certificate = load_certificate(cert_name or "server")
        if cert_name:
            logger.warning("DEMO: using certificate %s instead of the server's own", cert_name)
        return load_own_private_key("server"), certificate, load_founder_public_key()
    except FileNotFoundError as exc:
        logger.error("missing key or certificate file (%s). Run first:\n"
                     "  python -m treasury.keys --name server   (and M1..M5)\n"
                     "  python -m treasury.founder certify", exc)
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
                send_json(conn, commitments_server.handle_upload(first, founder_pub, logger))
                return
            waiting = [first]
            recv = lambda: waiting.pop() if waiting else recv_json(conn)

            logger.info("connection from %s: starting handshake", address)
            result = server_handshake(send, recv, own_key, own_cert, founder_pub, log=logger,
                                      signed=signed, member_names=member_names(args.n))

            # Task 1.4: from here on, every frame is encrypted (y is erased inside).
            #          --weak no-encryption (task 1.5) gives a plain channel instead.
            channel = open_channel(result, "server", lambda data: send_frame(conn, data),
                                   lambda: recv_frame(conn), log=logger,
                                   encrypt=args.weak != "no-encryption")
            send, recv = channel.send, channel.recv

            pending = {}
            while True:
                message = recv()
                if message is None:
                    logger.info("%s closed the connection", result.member_name)
                    break
                logger.info("message from %s: %s", result.member_name, message)
                send(handle(message, result.member_name, pending, logger,
                            encrypted=args.weak != "no-encryption"))
        except HandshakeError:
            pass  # already logged by the handshake; closing the connection
        except (ProtocolError, OSError) as exc:
            logger.warning("connection from %s closed: %s", address, exc)
        except Exception as exc:
            logger.exception("connection from %s failed: %s", address, exc)
        finally:
            if result is not None:
                result.erase()
                logger.info("connection with %s ended: y erased", result.member_name)


def main() -> None:
    parser = build_parser("server")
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
    identity = load_identity(logger, args.cert)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((args.host, args.port))
        listener.listen()
        listener.settimeout(1.0)  # lets Ctrl+C stop the server on Windows
        logger.info("listening on %s:%d", args.host, args.port)
        try:
            while True:
                try:
                    conn, address = listener.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=serve_connection,
                                 args=(conn, address, identity, args, logger),
                                 daemon=True).start()
        except KeyboardInterrupt:
            logger.info("server stopped")


if __name__ == "__main__":
    main()