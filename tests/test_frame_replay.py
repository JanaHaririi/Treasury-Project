"""Task 1.11 tests: Mallory's forwarding mode replays or changes one encrypted frame,
and the real server closes the connection."""
import argparse
import contextlib
import io
import logging
import socket
import sys
import threading
import unittest
from unittest import mock

from treasury import frame_replay, mallory
from treasury import server as server_program
from treasury.certificates import create_certificate
from treasury.channel import open_channel
from treasury.framing import recv_frame, recv_json, send_frame, send_json
from treasury.handshake import member_handshake
from treasury.keys import generate_keypair, public_key_pem


class ListHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


def quiet_logger(name):
    logger = logging.getLogger(name)
    logger.handlers = []
    handler = ListHandler()
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger, handler.lines


def listen():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    return s, s.getsockname()


class HelperTests(unittest.TestCase):
    def test_handshake_frames_are_not_encrypted(self):
        self.assertFalse(frame_replay.is_encrypted(b'{"cert":{},"X":"04"}'))

    def test_encrypted_frame_and_counter(self):
        frame = (5).to_bytes(12, "big") + bytes(range(200, 230))
        self.assertTrue(frame_replay.is_encrypted(frame))
        self.assertEqual(frame_replay.frame_counter(frame), 5)
        self.assertIn("counter=5", frame_replay.describe(frame))

    def test_change_frame_flips_one_ciphertext_bit(self):
        frame = bytes(12) + b"\xaa" * 30
        changed, pos, old, new = frame_replay.change_frame(frame)
        self.assertEqual((pos, old, new), (12, 0xAA, 0xAB))
        self.assertEqual(changed[:12], frame[:12])          # nonce counter unchanged
        self.assertEqual(sum(a != b for a, b in zip(frame, changed)), 1)


class MalloryAgainstRealServerTests(unittest.TestCase):
    def setUp(self):
        founder = generate_keypair()
        self.founder_pub = founder.public_key()
        server_key, self.m1_key = generate_keypair(), generate_keypair()
        cert = lambda name, key: create_certificate(founder, name, public_key_pem(key)).to_dict()
        self.m1_cert = cert("M1", self.m1_key)
        identity = (server_key, cert("server", server_key), self.founder_pub)
        self.server_log, self.server_lines = quiet_logger("treasury.test-replay-server")
        self.mallory_log, self.mallory_lines = quiet_logger("treasury.test-replay-mallory")

        self.server_listener, self.server_address = listen()
        self.addCleanup(self.server_listener.close)
        args = argparse.Namespace(weak=None, n=5)

        def serve_one():
            conn, address = self.server_listener.accept()
            server_program.serve_connection(conn, address, identity, args, self.server_log)
        self.server_thread = threading.Thread(target=serve_one, daemon=True)
        self.server_thread.start()

    def run_attack(self, attack):
        mallory_listener, mallory_address = listen()
        self.addCleanup(mallory_listener.close)
        verdict = {}

        def mallory_one():
            member_sock, _ = mallory_listener.accept()
            verdict["stopped"] = frame_replay.handle_connection(
                member_sock, attack, 0, self.server_address, self.mallory_log)
        mallory_thread = threading.Thread(target=mallory_one, daemon=True)
        mallory_thread.start()

        sock = socket.create_connection(mallory_address)
        self.addCleanup(sock.close)
        result = member_handshake(lambda v: send_json(sock, v), lambda: recv_json(sock),
                                  "M1", self.m1_key, self.m1_cert, self.founder_pub)
        channel = open_channel(result, "member", lambda d: send_frame(sock, d), lambda: recv_frame(sock))
        channel.send({"type": "hello", "name": "M1"})
        replies = []
        while True:
            reply = channel.recv()
            if reply is None:
                break
            replies.append(reply)
        mallory_thread.join(10)
        self.server_thread.join(5)
        return verdict.get("stopped"), replies

    def test_replayed_frame_closes_the_connection(self):
        stopped, replies = self.run_attack("replay-frame")
        self.assertTrue(stopped)
        self.assertEqual(len(replies), 1)                   # the real frame was answered once
        self.assertTrue(any("replayed frame" in line for line in self.server_lines))
        self.assertTrue(any("REPLAY" in line for line in self.mallory_lines))

    def test_changed_frame_closes_the_connection(self):
        stopped, replies = self.run_attack("change-frame")
        self.assertTrue(stopped)
        self.assertEqual(replies, [])                       # never answered
        self.assertTrue(any("decryption FAILED" in line for line in self.server_lines))
        self.assertTrue(any("CHANGED byte 12" in line for line in self.mallory_lines))


class VerdictTests(unittest.TestCase):
    def test_mallory_reports_a_server_that_does_not_close(self):
        """A broken server that never checks anything: Mallory says the frame was ACCEPTED."""
        log, lines = quiet_logger("treasury.test-replay-verdict")
        server_listener, server_address = listen()
        mallory_listener, mallory_address = listen()
        self.addCleanup(server_listener.close)
        self.addCleanup(mallory_listener.close)

        def broken_server():
            conn, _ = server_listener.accept()
            with conn:
                while recv_frame(conn) is not None:
                    pass
        threading.Thread(target=broken_server, daemon=True).start()
        verdict = {}

        def mallory_one():
            s, _ = mallory_listener.accept()
            verdict["stopped"] = frame_replay.handle_connection(s, "replay-frame", 0, server_address, log)

        with mock.patch.object(frame_replay, "VERDICT_SECONDS", 0.5):
            t = threading.Thread(target=mallory_one, daemon=True)
            t.start()
            member = socket.create_connection(mallory_address)
            send_frame(member, bytes(12) + b"\x01" * 40)    # an "encrypted" frame with counter 0
            member.close()
            t.join(10)
        self.assertIs(verdict["stopped"], False)
        self.assertTrue(any("ACCEPTED" in line for line in lines))


class MalloryCommandLineTests(unittest.TestCase):
    def parse_fails(self, argv):
        with mock.patch.object(sys, "argv", ["mallory", *argv]), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            mallory.main()

    def test_attacks_a1_to_a7_still_need_weak(self):
        self.parse_fails(["--attack", "A1"])

    def test_frame_attack_rejects_negative_frame(self):
        self.parse_fails(["--attack", "replay-frame", "--frame", "-1"])

    def test_frame_attacks_run_without_weak(self):
        with mock.patch.object(sys, "argv", ["mallory", "--attack", "change-frame", "--frame", "2"]), \
                mock.patch.object(mallory, "run_frame_attack") as run:
            mallory.main()
        self.assertEqual(run.call_args.args[:2], ("change-frame", 2))


if __name__ == "__main__":
    unittest.main()
