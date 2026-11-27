"""Tasks 1.6 - 1.8 retested over the encrypted channel, inside the real server code."""
import argparse
import logging
import socket
import threading
import unittest

from treasury import login
from treasury import member as member_program
from treasury import server as server_program
from treasury.certificates import create_certificate
from treasury.channel import open_channel
from treasury.framing import recv_frame, recv_json, send_frame, send_json
from treasury.handshake import member_handshake
from treasury.keys import generate_keypair, public_key_pem


class LogLines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


class LoginOverChannelTests(unittest.TestCase):
    def setUp(self):
        server_program.registered.clear()
        self.founder = generate_keypair()
        self.server_key, self.m1_key = generate_keypair(), generate_keypair()
        cert = lambda name, key: create_certificate(self.founder, name, public_key_pem(key)).to_dict()
        self.server_cert, self.m1_cert = cert("server", self.server_key), cert("M1", self.m1_key)
        self.logger = logging.getLogger("treasury.test-login-server")
        self.logger.handlers, self.logger.propagate = [], False
        self.logger.setLevel(logging.INFO)
        self.log = LogLines()
        self.logger.addHandler(self.log)

    def connect(self):
        """Real server.serve_connection on one end of a socket pair. Returns (send, recv)."""
        member_sock, server_sock = socket.socketpair()
        identity = (self.server_key, self.server_cert, self.founder.public_key())
        args = argparse.Namespace(weak=None, n=5)
        thread = threading.Thread(target=server_program.serve_connection,
                                  args=(server_sock, "test", identity, args, self.logger))
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(member_sock.close)
        result = member_handshake(lambda v: send_json(member_sock, v), lambda: recv_json(member_sock),
                                  "M1", self.m1_key, self.m1_cert, self.founder.public_key())
        channel = open_channel(result, "member", lambda d: send_frame(member_sock, d),
                               lambda: recv_frame(member_sock))
        return channel.send, channel.recv

    def ask(self, send, recv, message):
        send(message)
        return recv()

    def test_register_and_both_logins(self):
        send, recv = self.connect()
        x_M, X_M = login.new_login_secret()
        self.assertTrue(self.ask(send, recv, {"type": "register", "X_M": format(X_M, "x")})["ok"])

        k, R = login.make_R()
        e = int(self.ask(send, recv, {"type": "login", "R": format(R, "x")})["e"], 16)
        z = login.make_z(k, x_M, e)
        self.assertTrue(self.ask(send, recv, {"type": "login-z", "z": format(z, "x")})["ok"])

        N = int(self.ask(send, recv, {"type": "nonce-request"})["N"], 16)
        R, z, _ = login.make_noninteractive_login("M1", x_M, X_M, N)
        self.assertTrue(self.ask(send, recv, {"type": "login-ni", "R": format(R, "x"), "z": format(z, "x")})["ok"])
        self.assertTrue(any("g^z = R*X^e: OK" in line for line in self.log.lines))

    def test_first_X_M_is_kept(self):
        send, recv = self.connect()
        first = login.new_login_secret()[1]
        second = login.new_login_secret()[1]
        self.assertTrue(self.ask(send, recv, {"type": "register", "X_M": format(first, "x")})["ok"])
        self.assertFalse(self.ask(send, recv, {"type": "register", "X_M": format(second, "x")})["ok"])
        self.assertEqual(server_program.registered["M1"], first)

    def test_wrong_secret_fails(self):
        send, recv = self.connect()
        x_M, X_M = login.new_login_secret()
        self.ask(send, recv, {"type": "register", "X_M": format(X_M, "x")})
        k, R = login.make_R()
        e = int(self.ask(send, recv, {"type": "login", "R": format(R, "x")})["e"], 16)
        z = login.make_z(k, x_M + 1, e)
        self.assertFalse(self.ask(send, recv, {"type": "login-z", "z": format(z, "x")})["ok"])

    def test_each_N_accepted_once(self):
        send, recv = self.connect()
        x_M, X_M = login.new_login_secret()
        self.ask(send, recv, {"type": "register", "X_M": format(X_M, "x")})
        N = int(self.ask(send, recv, {"type": "nonce-request"})["N"], 16)
        R, z, _ = login.make_noninteractive_login("M1", x_M, X_M, N)
        message = {"type": "login-ni", "R": format(R, "x"), "z": format(z, "x")}
        self.assertTrue(self.ask(send, recv, message)["ok"])
        self.assertFalse(self.ask(send, recv, message)["ok"])            # same (R, z) again

    def test_login_before_register_and_bad_messages(self):
        send, recv = self.connect()
        self.assertFalse(self.ask(send, recv, {"type": "login", "R": "5"})["ok"])
        self.assertFalse(self.ask(send, recv, {"type": "register", "X_M": "not hex"})["ok"])
        self.assertFalse(self.ask(send, recv, {"type": "login-z", "z": "1"})["ok"])

    def test_member_program_functions(self):
        send, recv = self.connect()
        x_M, X_M = login.new_login_secret()
        quiet = logging.getLogger("treasury.test-login-member")
        quiet.handlers, quiet.propagate = [logging.NullHandler()], False
        self.ask(send, recv, {"type": "register", "X_M": format(X_M, "x")})
        self.assertTrue(member_program.interactive_login(send, recv, x_M, quiet))
        self.assertTrue(member_program.noninteractive_login(send, recv, "M1", x_M, X_M, quiet))


if __name__ == "__main__":
    unittest.main()
