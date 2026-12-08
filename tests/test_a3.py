"""Bonus attack A3 tests: a 4-bit login challenge is guessable, a 128-bit one is not."""
import argparse
import logging
import secrets
import socket
import threading
import unittest

from treasury import attack_a3, login
from treasury import server as server_program
from treasury.certificates import create_certificate
from treasury.channel import open_channel
from treasury.config import G, P, Q
from treasury.framing import recv_frame, recv_json, send_frame, send_json
from treasury.handshake import member_handshake
from treasury.keys import generate_keypair, public_key_pem

LOG = logging.getLogger("test-a3")
LOG.addHandler(logging.NullHandler())


class ChallengeSizeTests(unittest.TestCase):
    def test_short_challenge_is_4_bits(self):
        self.assertTrue(all(login.make_challenge(short=True) < 16 for _ in range(200)))

    def test_full_challenge_is_large(self):
        self.assertTrue(any(login.make_challenge() >= 2 ** 120 for _ in range(50)))


class ForgeMathTests(unittest.TestCase):
    """The forged (R, z) passes the honest check exactly when the guess matches."""

    def setUp(self):
        self.x_M, self.X_M = login.new_login_secret()

    def test_passes_only_when_guess_matches(self):
        guessed_e = 7
        R, z = attack_a3.forge_attempt(self.X_M, guessed_e)
        self.assertTrue(login.check_login(R, z, guessed_e, self.X_M))       # e == e'
        for other in range(16):
            if other != guessed_e:
                self.assertFalse(login.check_login(R, z, other, self.X_M))  # e != e'

    def test_uses_only_public_key(self):
        # forge_attempt takes X_M, never x_M: a wrong x_M cannot change its result.
        R, z = attack_a3.forge_attempt(self.X_M, 3)
        self.assertTrue(login.check_login(R, z, 3, self.X_M))


class ChannelMixin:
    weak = None

    def setUp(self):
        server_program.registered.clear()
        self.founder = generate_keypair()
        self.server_key = generate_keypair()
        self.m3_key = generate_keypair()
        cert = lambda name, key: create_certificate(self.founder, name, public_key_pem(key)).to_dict()
        self.server_cert = cert("server", self.server_key)
        self.m3_cert = cert("M3", self.m3_key)
        # M3's login secret: the test knows x_M only to make the PUBLIC X_M; the attack uses X_M.
        self.x_M, self.X_M = login.new_login_secret()

    def connect(self):
        member_sock, server_sock = socket.socketpair()
        identity = (self.server_key, self.server_cert, self.founder.public_key())
        args = argparse.Namespace(weak=self.weak, n=5, t=3)
        thread = threading.Thread(target=server_program.serve_connection,
                                  args=(server_sock, "test", identity, args, LOG))
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(member_sock.close)
        result = member_handshake(lambda v: send_json(member_sock, v), lambda: recv_json(member_sock),
                                  "M3", self.m3_key, self.m3_cert, self.founder.public_key())
        channel = open_channel(result, "member", lambda d: send_frame(member_sock, d),
                               lambda: recv_frame(member_sock))
        channel.send({"type": "register", "X_M": format(self.X_M, "x")})   # no proof needed to register
        channel.recv()
        return channel


class WeakChannelTests(ChannelMixin, unittest.TestCase):
    weak = "short-challenge"

    def test_short_challenge_is_broken_without_x_M(self):
        channel = self.connect()
        ok, attempts = attack_a3.brute_force(channel.send, channel.recv, self.X_M, 500)
        self.assertTrue(ok)
        self.assertLessEqual(attempts, 500)

    def test_server_sends_only_4_bit_challenges(self):
        channel = self.connect()
        for _ in range(20):
            R, _z = attack_a3.forge_attempt(self.X_M, 0)
            channel.send({"type": "login", "R": format(R, "x")})
            self.assertLess(int(channel.recv()["e"], 16), 16)
            channel.send({"type": "login-z", "z": "1"})
            channel.recv()


class SecureChannelTests(ChannelMixin, unittest.TestCase):
    weak = None

    def test_full_challenge_resists_guessing(self):
        channel = self.connect()
        ok, attempts = attack_a3.brute_force(channel.send, channel.recv, self.X_M, 40)
        self.assertFalse(ok)
        self.assertEqual(attempts, 40)

    def test_server_sends_large_challenges(self):
        channel = self.connect()
        R, _z = attack_a3.forge_attempt(self.X_M, 0)
        channel.send({"type": "login", "R": format(R, "x")})
        self.assertGreater(int(channel.recv()["e"], 16).bit_length(), 64)


if __name__ == "__main__":
    unittest.main()
