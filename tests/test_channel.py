"""Task 1.4 tests: session keys, the AES-256-GCM channel with strict counters,
and the channel plugged into the handshake and the real server.
Task 1.5 tests: --weak no-encryption sends plain frames after the handshake."""
import argparse
import logging
import socket
import threading
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from treasury import server as server_program
from treasury.certificates import create_certificate
from treasury.channel import (ChannelError, PlainChannel, SecureChannel, channel_info,
                              derive_directional_keys, open_channel)
from treasury.cli import build_parser, parse_args
from treasury.config import GROUP
from treasury.encoding import canonical_json, sha256
from treasury.framing import ProtocolError, recv_frame, recv_json, send_frame, send_json
from treasury.handshake import member_handshake, point_hex
from treasury.keys import generate_keypair, public_key_pem


def session():
    """Fresh x, y as in the handshake: both sides' shared secrets and X, Y."""
    x, y = generate_keypair(), generate_keypair()
    X_hex, Y_hex = point_hex(x), point_hex(y)
    member_secret = x.exchange(ec.ECDH(), y.public_key())
    server_secret = y.exchange(ec.ECDH(), x.public_key())
    return member_secret, server_secret, X_hex, Y_hex


def channel_pair():
    """(member channel, server channel) using keys from a fresh session."""
    secret, _, X_hex, Y_hex = session()
    m_to_s, s_to_m = derive_directional_keys(secret, "M1", X_hex, Y_hex)
    return SecureChannel(m_to_s, s_to_m), SecureChannel(s_to_m, m_to_s)


class KeyDerivationTests(unittest.TestCase):
    def test_both_sides_get_the_same_keys(self):
        m_secret, s_secret, X_hex, Y_hex = session()
        self.assertEqual(m_secret, s_secret)
        self.assertEqual(derive_directional_keys(m_secret, "M1", X_hex, Y_hex),
                         derive_directional_keys(s_secret, "M1", X_hex, Y_hex))

    def test_two_different_32_byte_keys(self):
        m_secret, _, X_hex, Y_hex = session()
        k1, k2 = derive_directional_keys(m_secret, "M1", X_hex, Y_hex)
        self.assertEqual((len(k1), len(k2)), (32, 32))
        self.assertNotEqual(k1, k2)

    def test_info_matches_the_handout(self):
        _, _, X_hex, Y_hex = session()
        expected = (b"ICS505|" + GROUP.encode() + b"|channel|"
                    + sha256(canonical_json(["hs", GROUP, "M1", X_hex, Y_hex])))
        self.assertEqual(channel_info("M1", X_hex, Y_hex), expected)

    def test_hkdf_output_split(self):
        m_secret, _, X_hex, Y_hex = session()
        okm = HKDF(hashes.SHA256(), 64, None, channel_info("M1", X_hex, Y_hex)).derive(m_secret)
        self.assertEqual(derive_directional_keys(m_secret, "M1", X_hex, Y_hex), (okm[:32], okm[32:]))

    def test_keys_depend_on_name_and_transcript(self):
        m_secret, _, X_hex, Y_hex = session()
        base = derive_directional_keys(m_secret, "M1", X_hex, Y_hex)
        self.assertNotEqual(base, derive_directional_keys(m_secret, "M2", X_hex, Y_hex))
        self.assertNotEqual(base, derive_directional_keys(m_secret, "M1", Y_hex, X_hex))


class ChannelTests(unittest.TestCase):
    def test_round_trip_both_directions(self):
        member, server = channel_pair()
        self.assertEqual(server.decrypt(member.encrypt(b"login")), b"login")
        self.assertEqual(member.decrypt(server.encrypt(b"ok")), b"ok")

    def test_nonce_is_a_counter_from_zero_in_each_direction(self):
        member, server = channel_pair()
        frames = [member.encrypt(b"m%d" % i) for i in range(3)]
        self.assertEqual([f[:12] for f in frames], [i.to_bytes(12, "big") for i in range(3)])
        self.assertEqual(server.encrypt(b"s")[:12], bytes(12))  # server -> member starts at 0 too
        for f in frames:
            server.decrypt(f)
        self.assertEqual(server.receive_counter, 3)

    def test_frame_is_nonce_plus_ciphertext_and_tag(self):
        member, _ = channel_pair()
        frame = member.encrypt(b"hello")
        self.assertEqual(len(frame), 12 + len(b"hello") + 16)
        self.assertNotIn(b"hello", frame)

    def test_replayed_frame_is_rejected(self):
        member, server = channel_pair()
        frame = member.encrypt(b"spend 50")
        server.decrypt(frame)
        with self.assertRaisesRegex(ChannelError, "replayed"):
            server.decrypt(frame)

    def test_skipped_frame_is_rejected(self):
        member, server = channel_pair()
        member.encrypt(b"first")  # never delivered
        with self.assertRaisesRegex(ChannelError, "skipped"):
            server.decrypt(member.encrypt(b"second"))

    def test_changed_ciphertext_is_rejected(self):
        member, server = channel_pair()
        frame = bytearray(member.encrypt(b"spend 50"))
        frame[15] ^= 0x01
        with self.assertRaisesRegex(ChannelError, "decryption FAILED"):
            server.decrypt(bytes(frame))
        self.assertEqual(server.receive_counter, 0)  # a rejected frame does not count

    def test_changed_tag_is_rejected(self):
        member, server = channel_pair()
        frame = bytearray(member.encrypt(b"spend 50"))
        frame[-1] ^= 0x80
        with self.assertRaises(ChannelError):
            server.decrypt(bytes(frame))

    def test_wrong_direction_key_is_rejected(self):
        member, _ = channel_pair()
        frame = member.encrypt(b"hi")
        with self.assertRaises(ChannelError):
            member.decrypt(frame)  # the member's receive key is the server->member key

    def test_short_frame_is_rejected(self):
        _, server = channel_pair()
        with self.assertRaisesRegex(ChannelError, "too short"):
            server.decrypt(bytes(20))

    def test_channel_error_is_a_protocol_error(self):
        self.assertTrue(issubclass(ChannelError, ProtocolError))


class SocketTests(unittest.TestCase):
    def test_send_and_recv_dicts_over_a_socket(self):
        left, right = socket.socketpair()
        try:
            secret, _, X_hex, Y_hex = session()
            m_to_s, s_to_m = derive_directional_keys(secret, "M1", X_hex, Y_hex)
            member = SecureChannel(m_to_s, s_to_m, lambda b: send_frame(left, b), lambda: recv_frame(left))
            server = SecureChannel(s_to_m, m_to_s, lambda b: send_frame(right, b), lambda: recv_frame(right))
            request = {"op": "spend", "body": {"amount": 50, "reason": "pizza"}}
            member.send(request)
            self.assertEqual(server.recv(), request)
            server.send({"ok": True})
            self.assertEqual(member.recv(), {"ok": True})
            left.close()
            self.assertIsNone(server.recv())  # peer closed
        finally:
            right.close()

    def test_wire_bytes_are_length_then_counter(self):
        left, right = socket.socketpair()
        try:
            member, _ = channel_pair()
            member.send_raw = lambda b: send_frame(left, b)
            member.send({"type": "hello"})
            wire = right.recv(4096)
            length = int.from_bytes(wire[:4], "big")
            self.assertEqual(length, len(wire) - 4)
            self.assertEqual(wire[4:16], bytes(12))  # counter 0
            self.assertNotIn(b"hello", wire)
        finally:
            left.close()
            right.close()


class ServerFixture(unittest.TestCase):
    """A real server.serve_connection on one end of a socket pair (no tests of its own)."""

    def setUp(self):
        self.founder = generate_keypair()
        self.server_key, self.m1_key = generate_keypair(), generate_keypair()
        cert = lambda name, key: create_certificate(self.founder, name, public_key_pem(key)).to_dict()
        self.server_cert, self.m1_cert = cert("server", self.server_key), cert("M1", self.m1_key)
        self.logger = logging.getLogger("treasury.test-server")
        self.logger.addHandler(logging.NullHandler())
        self.logger.propagate = False

    def connect(self, server_weak=None, member_encrypt=True):
        """Start server.serve_connection on one end of a socket pair; return the member end."""
        member_sock, server_sock = socket.socketpair()
        identity = (self.server_key, self.server_cert, self.founder.public_key())
        args = argparse.Namespace(weak=server_weak, n=5)
        self.thread = threading.Thread(target=server_program.serve_connection,
                                       args=(server_sock, "test", identity, args, self.logger))
        self.thread.start()
        self.addCleanup(member_sock.close)
        result = member_handshake(lambda v: send_json(member_sock, v), lambda: recv_json(member_sock),
                                  "M1", self.m1_key, self.m1_cert, self.founder.public_key())
        sent = []

        def send_raw(data):
            sent.append(data)
            send_frame(member_sock, data)
        channel = open_channel(result, "member", send_raw, lambda: recv_frame(member_sock),
                               encrypt=member_encrypt)
        return channel, result, member_sock, sent


class PluggedIntoHandshakeTests(ServerFixture):
    """28 Nov: the channel runs after P1's handshake, inside the real server code."""

    def test_hello_over_the_encrypted_channel(self):
        channel, result, sock, sent = self.connect()
        self.assertIsNone(result.ephemeral_private)          # x erased after the keys
        channel.send({"type": "hello", "name": "M1"})
        reply = channel.recv()
        self.assertEqual(reply["type"], "hello-ack")
        self.assertEqual(sent[0][:12], bytes(12))           # first frame has counter 0
        sock.close()
        self.thread.join(5)

    def test_server_closes_on_a_replayed_frame(self):
        channel, _, sock, sent = self.connect()
        channel.send({"type": "hello"})
        channel.recv()
        send_frame(sock, sent[0])                           # same frame again (counter 0)
        self.assertIsNone(recv_frame(sock))                 # server closed the connection
        self.thread.join(5)
        self.assertFalse(self.thread.is_alive())

    def test_server_closes_on_a_changed_frame(self):
        channel, _, sock, _ = self.connect()
        frame = bytearray(channel.encrypt(b'{"type":"hello"}'))
        frame[20] ^= 0x01
        send_frame(sock, bytes(frame))
        self.assertIsNone(recv_frame(sock))
        self.thread.join(5)



class NoEncryptionTests(ServerFixture):
    """29 Nov, task 1.5: --weak no-encryption. The handshake runs, then plain frames."""

    def test_option_is_accepted(self):
        args = parse_args(build_parser("server"), ["--weak", "no-encryption"])
        self.assertEqual(args.weak, "no-encryption")

    def test_plain_hello_with_weak_server(self):
        channel, result, sock, sent = self.connect(server_weak="no-encryption", member_encrypt=False)
        self.assertIsInstance(channel, PlainChannel)
        self.assertIsNone(result.ephemeral_private)          # x still erased
        channel.send({"type": "hello", "name": "M1"})
        self.assertEqual(channel.recv()["type"], "hello-ack")
        self.assertIn(b'"type":"hello"', sent[0])            # readable on the wire
        sock.close()
        self.thread.join(5)

    def test_secure_server_closes_on_a_plain_member(self):
        channel, _, sock, _ = self.connect(server_weak=None, member_encrypt=False)
        channel.send({"type": "hello"})
        self.assertIsNone(recv_frame(sock))                 # server could not decrypt: closed
        self.thread.join(5)

    def test_weak_server_closes_on_an_encrypting_member(self):
        channel, _, sock, _ = self.connect(server_weak="no-encryption", member_encrypt=True)
        channel.send({"type": "hello"})
        self.assertIsNone(recv_frame(sock))
        self.thread.join(5)


if __name__ == "__main__":
    unittest.main()