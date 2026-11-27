"""Milestone 1, task 1.4: session keys and the encrypted channel (Person 2).

After P1's handshake (handshake.py) both sides know the same ECDH shared secret
(x*Y on the member side, y*X on the server side). From it:

    info = "ICS505|" + GROUP + "|channel|"  followed by
           SHA-256(canonical bytes of ["hs", GROUP, member name, X, Y])
    HKDF-SHA256(shared secret, no salt, info) -> 64 bytes
        first 32 bytes: AES key member -> server
        last 32 bytes:  AES key server -> member

Every later frame (still inside the usual 4-byte length prefix) is

    12-byte nonce || AES-256-GCM ciphertext (the last 16 bytes are the GCM tag)

The nonce is a big-endian counter that starts at 0 in each direction. The
receiver closes the connection if the counter is not the next one it expects
(replayed or skipped frame) or if decryption fails (changed frame, wrong key).

SecureChannel.send(dict) and recv() -> dict work like the starter's
send_json / recv_json, so the code after the handshake does not change.
"""
import json

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import GROUP
from .encoding import canonical_json, sha256
from .framing import ProtocolError
from .keys import generate_keypair

KEY_BYTES = 32           # AES-256
NONCE_BYTES = 12         # GCM nonce = the frame counter
TAG_BYTES = 16           # GCM authentication tag at the end of the ciphertext
MAX_COUNTER = 2 ** (8 * NONCE_BYTES) - 1


class ChannelError(ProtocolError):
    """Replayed, skipped, changed or broken frame: the connection must be closed.

    It is a ProtocolError, so server.py and member.py already close the
    connection when it is raised."""


def generate_p256_keypair():
    """A P-256 key pair (same helper P1 uses for x and y in the handshake)."""
    return generate_keypair()


def build_handshake_transcript(member_name: str, X_hex: str, Y_hex: str) -> list:
    """Return the exact transcript list specified in the project handout."""
    return ["hs", GROUP, member_name, X_hex, Y_hex]


def channel_info(member_name: str, X_hex: str, Y_hex: str) -> bytes:
    """HKDF info: "ICS505|GROUP|channel|" + the raw 32-byte SHA-256 of the transcript."""
    transcript_hash = sha256(canonical_json(build_handshake_transcript(member_name, X_hex, Y_hex)))
    return ("ICS505|" + GROUP + "|channel|").encode("utf-8") + transcript_hash


def derive_directional_keys(shared_secret: bytes, member_name: str,
                             X_hex: str, Y_hex: str) -> tuple[bytes, bytes]:
    """HKDF-SHA256 -> (member->server key, server->member key), 32 bytes each."""
    okm = HKDF(algorithm=hashes.SHA256(), length=2 * KEY_BYTES, salt=None,
               info=channel_info(member_name, X_hex, Y_hex)).derive(shared_secret)
    return okm[:KEY_BYTES], okm[KEY_BYTES:]


class SecureChannel:
    """AES-256-GCM frames with a strict counter in each direction.

    send_key / receive_key: this side's two keys (the member sends with the
    first HKDF key, the server sends with the second one).
    send_raw(bytes) / recv_raw() -> bytes | None: move one raw frame over the
    connection (framing.send_frame / recv_frame). They are only needed for
    send() and recv(); encrypt() and decrypt() work on their own.
    """

    def __init__(self, send_key: bytes, receive_key: bytes,
                 send_raw=None, recv_raw=None, log=None, peer: str = "peer"):
        if len(send_key) != KEY_BYTES or len(receive_key) != KEY_BYTES:
            raise ValueError("AES-256-GCM needs 32-byte keys")
        self._send_aead = AESGCM(send_key)
        self._receive_aead = AESGCM(receive_key)
        self.send_counter = 0       # counter of the next frame we send
        self.receive_counter = 0    # counter we expect on the next frame we receive
        self.send_raw = send_raw
        self.recv_raw = recv_raw
        self.log = log
        self.peer = peer

    # ----- bytes level -----

    def encrypt(self, plaintext: bytes) -> bytes:
        """Return nonce || ciphertext for the next counter, then move the counter on."""
        if self.send_counter > MAX_COUNTER:
            raise ChannelError("send counter used up: open a new connection")
        nonce = self.send_counter.to_bytes(NONCE_BYTES, "big")
        frame = nonce + self._send_aead.encrypt(nonce, plaintext, None)
        self.send_counter += 1
        return frame

    def decrypt(self, frame: bytes) -> bytes:
        """Check the counter, then decrypt. Raises ChannelError on any problem."""
        if len(frame) < NONCE_BYTES + TAG_BYTES:
            raise ChannelError(f"frame of {len(frame)} bytes is too short")
        counter = int.from_bytes(frame[:NONCE_BYTES], "big")
        if counter != self.receive_counter:
            kind = "replayed" if counter < self.receive_counter else "skipped"
            raise ChannelError(f"frame counter {counter}, expected {self.receive_counter}: "
                               f"{kind} frame")
        try:
            plaintext = self._receive_aead.decrypt(frame[:NONCE_BYTES], frame[NONCE_BYTES:], None)
        except InvalidTag:
            raise ChannelError(f"frame counter {counter}: decryption FAILED "
                               f"(frame changed or wrong key)")
        self.receive_counter += 1
        return plaintext

    # ----- message level: same use as send_json / recv_json -----

    def send(self, value) -> None:
        frame = self.encrypt(canonical_json(value))
        self.send_raw(frame)
        self._log("info", f"sent encrypted frame to {self.peer}: counter={self.send_counter - 1} "
                          f"ciphertext={frame[NONCE_BYTES:NONCE_BYTES + 4].hex()} "
                          f"({len(frame)} bytes)")

    def recv(self):
        """Next message as a dict, or None if the peer closed the connection."""
        frame = self.recv_raw()
        if frame is None:
            return None
        try:
            plaintext = self.decrypt(frame)
        except ChannelError as exc:
            self._log("warning", f"frame from {self.peer} REJECTED: {exc}, closing connection")
            raise
        try:
            value = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ChannelError("decrypted frame is not valid JSON")
        self._log("info", f"received encrypted frame from {self.peer}: "
                          f"counter={self.receive_counter - 1} decryption OK")
        return value

    def _log(self, level: str, message: str) -> None:
        if self.log is not None:
            getattr(self.log, level)(message)


# ---------------------------------------------------------------------------
# Task 1.5 (29 Nov): --weak no-encryption, only for capture 1_plain
# ---------------------------------------------------------------------------

class PlainChannel:
    """WEAK: the handshake has run, but every frame is the plain JSON bytes.

    Same send(dict) / recv() as SecureChannel, so nothing else changes. Used
    only to make capture 1_plain, where Wireshark shows R, z and the request.
    """

    def __init__(self, send_raw, recv_raw, log=None, peer: str = "peer"):
        self.send_raw = send_raw
        self.recv_raw = recv_raw
        self.log = log
        self.peer = peer
        self.sent = 0
        self.received = 0

    def send(self, value) -> None:
        data = canonical_json(value)
        self.send_raw(data)
        self.sent += 1
        self._log(f"WEAK no-encryption: sent PLAIN frame #{self.sent - 1} to {self.peer} "
                  f"({len(data)} bytes, readable in Wireshark)")

    def recv(self):
        data = self.recv_raw()
        if data is None:
            return None
        try:
            value = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._log(f"frame from {self.peer} is not plain JSON (is the other side encrypting?), "
                      f"closing connection")
            raise ChannelError("frame is not plain JSON")
        self.received += 1
        self._log(f"WEAK no-encryption: received PLAIN frame #{self.received - 1} from {self.peer}")
        return value

    def _log(self, message: str) -> None:
        if self.log is not None:
            self.log.warning(message)


# ---------------------------------------------------------------------------
# Task 1.4 (28 Nov): plug the channel into P1's handshake
# ---------------------------------------------------------------------------

def open_channel(result, role: str, send_raw, recv_raw, log=None, encrypt: bool = True):
    """Turn a finished handshake into this side's channel.

    result: the HandshakeResult from member_handshake / server_handshake.
    role:   "member" or "server" (decides which key sends and which receives).
    send_raw / recv_raw: framing.send_frame / recv_frame bound to the socket.
    encrypt=False is --weak no-encryption (task 1.5): a PlainChannel instead.

    x (or y) is erased right after the keys are derived: nothing needs it
    again, and without it nobody can recompute the session keys later.
    """
    if role not in ("member", "server"):
        raise ValueError("role must be 'member' or 'server'")
    if not encrypt:
        result.erase()
        peer = "server" if role == "member" else result.member_name
        if log is not None:
            log.warning(f"WEAK no-encryption: handshake with {peer} done, {'x' if role == 'member' else 'y'} "
                        f"erased, NO session keys: every frame from now on is sent in clear")
        return PlainChannel(send_raw, recv_raw, log=log, peer=peer)
    m_to_s, s_to_m = derive_directional_keys(result.shared_secret(), result.member_name,
                                             result.X_hex, result.Y_hex)
    result.erase()
    if role == "member":
        send_key, receive_key, peer, own = m_to_s, s_to_m, "server", "x"
    else:
        send_key, receive_key, peer, own = s_to_m, m_to_s, result.member_name, "y"
    if log is not None:
        info_hash = channel_info(result.member_name, result.X_hex, result.Y_hex)[-32:].hex()[:8]
        log.info(f"session keys with {peer}: HKDF-SHA256 info=ICS505|{GROUP}|channel|{info_hash}..., "
                 f"64 bytes -> member->server key + server->member key; {own} erased; "
                 f"AES-256-GCM channel ON, counters start at 0")
    return SecureChannel(send_key, receive_key, send_raw, recv_raw, log=log, peer=peer)