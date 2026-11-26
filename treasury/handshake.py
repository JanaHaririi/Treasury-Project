"""Milestone 1, task 1.3: the signed handshake (Person 1).

For every connection:
    1. member -> server: {"cert": member certificate, "X": X}
    2. server -> member: {"cert": server certificate, "Y": Y,
                          "sig": server signature on ["hs-server", GROUP, member name, X, Y]}
    3. member -> server: {"sig": member signature on ["hs-member", GROUP, member name, X, Y]}

x and y are fresh for every connection; X = xP and Y = yP are sent as the hex of
the uncompressed P-256 point. Each side checks the other's certificate (task 1.2)
and signature, and raises HandshakeError on any failure so the caller closes the
connection. Call result.erase() when the connection ends.

The functions take `send(dict)` and `recv() -> dict` so they work with the shared
framing functions (and with Mallory's proxy in attack A1).
With signed=False (--weak unsigned-handshake, attack A1) nobody signs or checks
the handshake signatures; certificates are still exchanged and checked.
"""
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .certificates import verify_certificate
from .config import GROUP, MEMBER_NAMES
from .keys import generate_keypair, load_public_key_pem, sign, verify


class HandshakeError(Exception):
    """Any handshake failure: the caller must close the connection."""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def point_hex(key) -> str:
    """Hex of the uncompressed P-256 point (04 || x || y). Accepts a private or public key."""
    if isinstance(key, ec.EllipticCurvePrivateKey):
        key = key.public_key()
    return key.public_bytes(serialization.Encoding.X962,
                            serialization.PublicFormat.UncompressedPoint).hex()


def point_from_hex(value) -> ec.EllipticCurvePublicKey:
    """Read X or Y. Rejects anything that is not an uncompressed point on P-256."""
    if not isinstance(value, str):
        raise HandshakeError("point is not a hex string")
    try:
        data = bytes.fromhex(value)
    except ValueError:
        raise HandshakeError("point is not valid hex")
    if len(data) != 65 or data[0] != 0x04:
        raise HandshakeError("point is not an uncompressed P-256 point")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)
    except ValueError:
        raise HandshakeError("point is not on the P-256 curve")


def server_transcript(member_name: str, X_hex: str, Y_hex: str) -> list:
    return ["hs-server", GROUP, member_name, X_hex, Y_hex]


def member_transcript(member_name: str, X_hex: str, Y_hex: str) -> list:
    return ["hs-member", GROUP, member_name, X_hex, Y_hex]


def _short(value) -> str:
    return str(value)[:8]


def _log(log, level: str, message: str) -> None:
    if log is not None:
        getattr(log, level)(message)


def _fail(log, message: str):
    _log(log, "warning", "handshake FAILED: " + message + ", closing connection")
    raise HandshakeError(message)


def _expect_dict(message, keys, log, step: str) -> dict:
    if not isinstance(message, dict) or not all(k in message for k in keys):
        _fail(log, f"{step}: message is missing {', '.join(keys)}")
    return message


@dataclass
class HandshakeResult:
    """What both sides know after a successful handshake.

    ephemeral_private is this side's fresh x (member) or y (server). P2's task 1.4
    uses shared_secret() for the session keys; then erase() removes x or y.
    """
    member_name: str
    X_hex: str
    Y_hex: str
    peer_certificate: dict
    peer_public_key: ec.EllipticCurvePublicKey
    peer_ephemeral: ec.EllipticCurvePublicKey
    ephemeral_private: ec.EllipticCurvePrivateKey | None

    def shared_secret(self) -> bytes:
        """ECDH of x and Y (member) or y and X (server)."""
        if self.ephemeral_private is None:
            raise HandshakeError("x/y already erased")
        return self.ephemeral_private.exchange(ec.ECDH(), self.peer_ephemeral)

    def erase(self) -> None:
        """Drop the only reference to x or y when the connection ends."""
        self.ephemeral_private = None


# ---------------------------------------------------------------------------
# Member side
# ---------------------------------------------------------------------------

def member_handshake(send, recv, member_name: str, own_private_key, own_certificate: dict,
                     founder_public_key, log=None, signed: bool = True) -> HandshakeResult:
    # Step 1: fresh x for this connection, send {cert, X}.
    x = generate_keypair()
    X_hex = point_hex(x)
    send({"cert": own_certificate, "X": X_hex})
    _log(log, "info", f"handshake step 1: sent certificate {member_name} and fresh X={_short(X_hex)}")

    # Step 2: receive {cert, Y, sig} from the server.
    reply = recv()
    keys = ("cert", "Y", "sig") if signed else ("cert", "Y")
    reply = _expect_dict(reply, keys, log, "step 2")
    server_cert = reply["cert"]
    if not verify_certificate(server_cert, founder_public_key, "server", log=log):
        _fail(log, "server certificate refused")
    server_key = load_public_key_pem(server_cert["public_key"])
    Y_hex = reply["Y"]
    Y = point_from_hex(Y_hex)

    if signed:
        sig = reply["sig"]
        if not isinstance(sig, str) or not verify(server_key, server_transcript(member_name, X_hex, Y_hex), sig):
            _fail(log, f"server signature on [hs-server, {GROUP}, {member_name}, "
                       f"X={_short(X_hex)}, Y={_short(Y_hex)}] is missing or invalid (sig={_short(sig)})")
        _log(log, "info", f"handshake step 2: server certificate OK, Y={_short(Y_hex)}, "
                          f"server signature OK (sig={_short(sig)})")
    else:
        _log(log, "warning", f"handshake step 2: WEAK unsigned-handshake, server signature not checked, "
                             f"Y={_short(Y_hex)}")

    # Step 3: sign the transcript and send it.
    if signed:
        my_sig = sign(own_private_key, member_transcript(member_name, X_hex, Y_hex))
        send({"sig": my_sig})
        _log(log, "info", f"handshake step 3: sent member signature (sig={_short(my_sig)})")
    else:
        send({})
        _log(log, "warning", "handshake step 3: WEAK unsigned-handshake, no member signature sent")

    _log(log, "info", f"handshake with server complete: X={_short(X_hex)} Y={_short(Y_hex)}")
    return HandshakeResult(member_name, X_hex, Y_hex, server_cert, server_key, Y, x)


# ---------------------------------------------------------------------------
# Server side
# ---------------------------------------------------------------------------

def server_handshake(send, recv, own_private_key, own_certificate: dict, founder_public_key,
                     log=None, signed: bool = True, member_names=MEMBER_NAMES) -> HandshakeResult:
    # Step 1: receive {cert, X} from the member.
    hello = _expect_dict(recv(), ("cert", "X"), log, "step 1")
    member_cert = hello["cert"]
    claimed = member_cert.get("name") if isinstance(member_cert, dict) else None
    if claimed not in member_names:
        _fail(log, f"certificate name {claimed!r} is not a member ({', '.join(member_names)})")
    if not verify_certificate(member_cert, founder_public_key, claimed, log=log):
        _fail(log, f"certificate of {claimed} refused")
    member_name = claimed
    member_key = load_public_key_pem(member_cert["public_key"])
    X_hex = hello["X"]
    X = point_from_hex(X_hex)
    _log(log, "info", f"handshake step 1 from {member_name}: certificate OK, X={_short(X_hex)}")

    # Step 2: fresh y for this connection, send {cert, Y, sig}.
    y = generate_keypair()
    Y_hex = point_hex(y)
    reply = {"cert": own_certificate, "Y": Y_hex}
    if signed:
        reply["sig"] = sign(own_private_key, server_transcript(member_name, X_hex, Y_hex))
        _log(log, "info", f"handshake step 2 to {member_name}: sent Y={_short(Y_hex)}, "
                          f"server signature sig={_short(reply['sig'])}")
    else:
        _log(log, "warning", f"handshake step 2 to {member_name}: WEAK unsigned-handshake, "
                             f"sent Y={_short(Y_hex)} without signature")
    send(reply)

    # Step 3: receive and check the member's signature.
    final = recv()
    if signed:
        final = _expect_dict(final, ("sig",), log, "step 3")
        sig = final["sig"]
        if not isinstance(sig, str) or not verify(member_key, member_transcript(member_name, X_hex, Y_hex), sig):
            _fail(log, f"signature of {member_name} on [hs-member, {GROUP}, {member_name}, "
                       f"X={_short(X_hex)}, Y={_short(Y_hex)}] is missing or invalid (sig={_short(sig)})")
        _log(log, "info", f"handshake step 3 from {member_name}: member signature OK (sig={_short(sig)})")
    else:
        _log(log, "warning", f"handshake step 3 from {member_name}: WEAK unsigned-handshake, "
                             f"member signature not checked")

    _log(log, "info", f"handshake with {member_name} complete: X={_short(X_hex)} Y={_short(Y_hex)}")
    return HandshakeResult(member_name, X_hex, Y_hex, member_cert, member_key, X, y)