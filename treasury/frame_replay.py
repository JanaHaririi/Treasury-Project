"""Milestone 1, task 1.11: frame replay (Person 2), Mallory's simple forwarding mode.

Mallory listens on port 6000. The member connects to her instead of the server,
and she forwards every frame both ways unchanged, except one encrypted frame
from the member (by default the first one, counter 0):

  --attack replay-frame   forward it, then send the SAME bytes to the server again.
                          The server sees the counter a second time
                          (SecureChannel.decrypt: "replayed frame") and closes.
  --attack change-frame   flip one bit of its ciphertext before forwarding it.
                          AES-GCM decryption fails (SecureChannel.decrypt:
                          "decryption FAILED") and the server closes.

Run, each in its own terminal (capture 6_replayed_frame with Wireshark):
  python -m treasury.server --name server
  python -m treasury.mallory --attack replay-frame      (or --attack change-frame)
  python -m treasury.member --name M1 --port 6000
"""
import json
import select
import socket
import threading
import time

from .channel import NONCE_BYTES, TAG_BYTES
from .config import HOST, MALLORY_PORT, SERVER_PORT
from .framing import ProtocolError, recv_frame, send_frame

FRAME_ATTACKS = ("replay-frame", "change-frame")


# ---------------------------------------------------------------------------
# What Mallory can see in a frame
# ---------------------------------------------------------------------------

def is_encrypted(frame: bytes) -> bool:
    """Handshake frames are JSON in clear; encrypted frames are nonce || ciphertext."""
    try:
        json.loads(frame.decode("utf-8"))
        return False
    except (UnicodeDecodeError, json.JSONDecodeError):
        return len(frame) >= NONCE_BYTES + TAG_BYTES


def frame_counter(frame: bytes) -> int:
    """The nonce counter at the start of an encrypted frame (readable by anyone)."""
    return int.from_bytes(frame[:NONCE_BYTES], "big")


def describe(frame: bytes) -> str:
    if is_encrypted(frame):
        return (f"encrypted, counter={frame_counter(frame)} "
                f"ciphertext={frame[NONCE_BYTES:NONCE_BYTES + 4].hex()} ({len(frame)} bytes)")
    try:
        value = json.loads(frame.decode("utf-8"))
        fields = ",".join(sorted(value)) if isinstance(value, dict) else type(value).__name__
        return f"clear JSON {{{fields}}} ({len(frame)} bytes)"
    except (UnicodeDecodeError, json.JSONDecodeError):
        return f"unknown ({len(frame)} bytes)"


def change_frame(frame: bytes) -> tuple[bytes, int, int, int]:
    """Flip the lowest bit of the first ciphertext byte (the nonce stays the same).

    Returns (changed frame, position, old byte, new byte)."""
    position = NONCE_BYTES
    changed = bytearray(frame)
    changed[position] ^= 0x01
    return bytes(changed), position, frame[position], changed[position]


# ---------------------------------------------------------------------------
# One member connection: forward both ways, attack one frame
# ---------------------------------------------------------------------------

ATTACKED_WORD = {"replay-frame": "replayed", "change-frame": "changed"}
VERDICT_SECONDS = 3.0   # how long Mallory waits for the server to react to her frame


def handle_connection(member_sock, attack: str, target_counter: int, server_address, log) -> bool | None:
    """Forward frames between the member and the server, replaying or changing one frame.

    Returns True if the server closed the connection by itself after the attacked
    frame (attack stopped), False if it did not, None if no frame was attacked.
    After the attack Mallory no longer passes the member's own close on to the
    server, so a close seen from the server is the server's own decision."""
    if attack not in FRAME_ATTACKS:
        raise ValueError(f"attack must be one of {FRAME_ATTACKS}")
    try:
        server_sock = socket.create_connection(server_address)
    except OSError as exc:
        log.error(f"cannot reach the server at {server_address[0]}:{server_address[1]}: {exc}")
        member_sock.close()
        return None
    log.info(f"member connected to Mallory; opened my own connection to the server "
             f"{server_address[0]}:{server_address[1]}")
    word = ATTACKED_WORD[attack]
    state = {"attacked_at": None, "server_closed": False}

    def member_to_server() -> None:
        index = 0
        try:
            while True:
                frame = recv_frame(member_sock)
                if frame is None:
                    break
                target = (state["attacked_at"] is None and is_encrypted(frame)
                          and frame_counter(frame) == target_counter)
                if target and attack == "change-frame":
                    changed, pos, old, new = change_frame(frame)
                    send_frame(server_sock, changed)
                    state["attacked_at"] = time.monotonic()
                    log.warning(f"member -> server frame {index}: {describe(frame)}; CHANGED byte {pos} "
                                f"(first ciphertext byte) {old:02x} -> {new:02x}, nonce counter kept "
                                f"at {frame_counter(frame)}; sent the changed frame")
                elif target:  # replay-frame
                    send_frame(server_sock, frame)
                    log.info(f"member -> server frame {index}: {describe(frame)}: captured and forwarded")
                    send_frame(server_sock, frame)
                    state["attacked_at"] = time.monotonic()
                    log.warning(f"REPLAY: sent the same frame to the server again: "
                                f"counter={frame_counter(frame)} "
                                f"ciphertext={frame[NONCE_BYTES:NONCE_BYTES + 4].hex()}")
                else:
                    send_frame(server_sock, frame)
                    log.info(f"member -> server frame {index}: {describe(frame)}: forwarded")
                index += 1
        except (ProtocolError, OSError):
            pass
        # Before the attack: pass the member's close on to the server as usual.
        # After it: keep the server side open, so only the server can close it.
        if state["attacked_at"] is None:
            try:
                server_sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def server_to_member() -> None:
        index = 0
        try:
            while True:
                ready, _, _ = select.select([server_sock], [], [], 0.5)
                if not ready:
                    attacked_at = state["attacked_at"]
                    if attacked_at is not None and time.monotonic() - attacked_at > VERDICT_SECONDS:
                        break  # the server did not react to the attacked frame
                    continue
                frame = recv_frame(server_sock)
                if frame is None:
                    state["server_closed"] = True
                    break
                try:
                    send_frame(member_sock, frame)
                except OSError:
                    pass  # the member is gone; keep watching the server
                log.info(f"server -> member frame {index}: {describe(frame)}: forwarded")
                index += 1
        except (ProtocolError, OSError):
            state["server_closed"] = True

    pump = threading.Thread(target=member_to_server, daemon=True)
    pump.start()
    server_to_member()
    for s in (member_sock, server_sock):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    pump.join(2)
    member_sock.close()
    server_sock.close()

    if state["attacked_at"] is None:
        log.info(f"connection ended before an encrypted frame with counter {target_counter} "
                 f"was seen: nothing attacked")
        return None
    if state["server_closed"]:
        log.warning(f"server CLOSED the connection after the {word} frame: attack STOPPED "
                    f"(the server log shows why)")
        return True
    log.warning(f"server did NOT close the connection within {VERDICT_SECONDS:.0f} s of the "
                f"{word} frame: it was ACCEPTED")
    return False


def run(attack: str, target_counter: int, log, listen_port: int = MALLORY_PORT,
        server_port: int = SERVER_PORT, host: str = HOST) -> None:
    """Listen on port 6000 and attack every member connection until Ctrl+C."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, listen_port))
        listener.listen()
        listener.settimeout(1.0)  # lets Ctrl+C stop Mallory on Windows
        log.info(f"{attack}: listening on {host}:{listen_port}, forwarding to {host}:{server_port}; "
                 f"target = member's encrypted frame with counter {target_counter}")
        try:
            while True:
                try:
                    member_sock, _ = listener.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=handle_connection,
                                 args=(member_sock, attack, target_counter, (host, server_port), log),
                                 daemon=True).start()
        except KeyboardInterrupt:
            log.info("mallory stopped")
