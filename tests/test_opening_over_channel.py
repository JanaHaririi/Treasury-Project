"""Tasks 2.5, 2.6 and 2.9 (A5) tests inside the real server code: login, signed
open-vault request, decryption shares with proofs, and P2's combine (task 2.7)."""
import argparse
import logging
import secrets
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from treasury import founder_shares, keys, login, opening_server, vault_server
from treasury import commitments_server
from treasury import server as server_program
from treasury.certificates import create_certificate
from treasury.channel import open_channel
from treasury.commitments import make_commitments, verification_key
from treasury.config import G, GROUP, P, Q
from treasury.framing import recv_frame, recv_json, send_frame, send_json
from treasury.handshake import member_handshake
from treasury.keys import generate_keypair, public_key_pem
from treasury.member_opening import open_vault
from treasury.opening import make_decryption_share
from treasury.requests import sign_request
from treasury.sharing import make_shares
from treasury.signed_commitments import sign_commitments
from treasury.vault import build_vault, encrypt_m, make_m, sign_vault

FILE = b"Club treasure: 1200 EGP\n"


class LogLines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


class OpeningTests(unittest.TestCase):
    t, n, weak = 3, 5, None

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        patch = mock.patch.object(vault_server, "opened_dir", lambda: self.tmp / "opened")
        patch.start()
        self.addCleanup(patch.stop)
        server_program.registered.clear()
        server_program.ledger.clear()
        server_program.last_sequences.clear()
        opening_server.accepted.clear()
        self.addCleanup(setattr, vault_server, "_stored", None)
        self.addCleanup(setattr, commitments_server, "_stored", None)

        self.founder = generate_keypair()
        self.server_key = generate_keypair()
        self.member_keys = {f"M{i}": generate_keypair() for i in range(1, self.n + 1)}
        cert = lambda name, key: create_certificate(self.founder, name, public_key_pem(key)).to_dict()
        self.server_cert = cert("server", self.server_key)
        self.certs = {name: cert(name, key) for name, key in self.member_keys.items()}

        # Founder setup (P1's 2.1 + 2.2, P2's 2.4), stored on the server.
        coefficients, self.shares = make_shares(secrets.randbelow(Q), self.t, self.n, Q)
        self.commitments = make_commitments(coefficients, P, G)
        commitments_server._stored = sign_commitments(self.founder, self.commitments, self.t, self.n)
        _, m = make_m()
        _, self.c1, c2 = encrypt_m(m, self.commitments[0])
        vault_server._stored = sign_vault(self.founder, build_vault(FILE, "treasure.txt", m, self.c1, c2))

        self.logger = logging.getLogger(f"treasury.test-opening-{id(self)}")
        self.logger.handlers, self.logger.propagate = [], False
        self.logger.setLevel(logging.INFO)
        self.log = LogLines()
        self.logger.addHandler(self.log)

    def connect(self, name):
        """Real serve_connection, then register, log in and send a signed open-vault request."""
        member_sock, server_sock = socket.socketpair()
        identity = (self.server_key, self.server_cert, self.founder.public_key())
        args = argparse.Namespace(weak=self.weak, n=self.n, t=self.t)
        thread = threading.Thread(target=server_program.serve_connection,
                                  args=(server_sock, "test", identity, args, self.logger))
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(member_sock.close)
        result = member_handshake(lambda v: send_json(member_sock, v), lambda: recv_json(member_sock),
                                  name, self.member_keys[name], self.certs[name], self.founder.public_key())
        channel = open_channel(result, "member", lambda d: send_frame(member_sock, d),
                               lambda: recv_frame(member_sock))
        ask = lambda message: (channel.send(message), channel.recv())[1]
        x_M, X_M = login.new_login_secret()
        ask({"type": "register", "X_M": format(X_M, "x")})
        k, R = login.make_R()
        e = int(ask({"type": "login", "R": format(R, "x")})["e"], 16)
        self.assertTrue(ask({"type": "login-z", "z": format(login.make_z(k, x_M, e), "x")})["ok"])
        request = sign_request(self.member_keys[name], GROUP, name, 1, "open-vault", {})
        self.assertTrue(ask({"type": "request", "request": request})["ok"])
        return ask

    def send_share(self, name, cheat=False, with_proof=True):
        i = int(name[1:])
        ask = self.connect(name)
        h_i = verification_key(self.commitments, i, P, Q)
        message = make_decryption_share(self.shares[i - 1], i, self.c1, h_i)
        if not with_proof:
            message = {"d": message["d"]}
        if cheat:
            message["d"] = message["d"] * G % P
        return ask({"type": "decryption-share", **{k: format(v, "x") for k, v in message.items()}})

    def opened_file(self):
        path = self.tmp / "opened" / "treasure.txt"
        return path.read_bytes() if path.exists() else None


class SecureOpeningTests(OpeningTests):
    def test_M1_M3_M5_open_the_vault(self):
        self.assertFalse(self.send_share("M1")["opened"])
        self.assertFalse(self.send_share("M3")["opened"])
        self.assertTrue(self.send_share("M5")["opened"])
        self.assertEqual(self.opened_file(), FILE)
        self.assertEqual(sum("c1^z = T2*d" in line and "OK, accepted" in line for line in self.log.lines), 3)

    def test_two_members_cannot_open(self):
        self.send_share("M2")
        self.assertFalse(self.send_share("M4")["opened"])
        self.assertIsNone(self.opened_file())

    def test_A5_secure_M3_rejected_and_another_member_opens(self):
        self.send_share("M1")
        reply = self.send_share("M3", cheat=True)
        self.assertFalse(reply["ok"])
        self.assertTrue(any("FAILED, M3 rejected" in line for line in self.log.lines))
        self.assertFalse(self.send_share("M5")["opened"])
        self.assertTrue(self.send_share("M2")["opened"])
        self.assertEqual(self.opened_file(), FILE)

    def test_share_without_proof_is_rejected(self):
        self.assertFalse(self.send_share("M1", with_proof=False)["ok"])

    def test_share_needs_an_open_request(self):
        member_sock, server_sock = socket.socketpair()
        identity = (self.server_key, self.server_cert, self.founder.public_key())
        args = argparse.Namespace(weak=None, n=self.n, t=self.t)
        thread = threading.Thread(target=server_program.serve_connection,
                                  args=(server_sock, "test", identity, args, self.logger))
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(member_sock.close)
        result = member_handshake(lambda v: send_json(member_sock, v), lambda: recv_json(member_sock),
                                  "M1", self.member_keys["M1"], self.certs["M1"], self.founder.public_key())
        channel = open_channel(result, "member", lambda d: send_frame(member_sock, d),
                               lambda: recv_frame(member_sock))
        channel.send({"type": "decryption-share", "d": "5", "T1": "5", "T2": "5", "z": "5"})
        self.assertEqual(channel.recv()["error"], "log in first")


class WeakNoProofTests(OpeningTests):
    weak = "no-proof"

    def test_A5_weak_vault_does_not_open(self):
        self.send_share("M1", with_proof=False)
        self.send_share("M3", with_proof=False, cheat=True)
        reply = self.send_share("M5", with_proof=False)
        self.assertTrue(reply["ok"])
        self.assertFalse(reply["opened"])
        self.assertIsNone(self.opened_file())
        self.assertTrue(any("nothing shows which one" in line for line in self.log.lines))

    def test_honest_members_still_open_it(self):
        for name in ("M2", "M4"):
            self.send_share(name, with_proof=False)
        self.assertTrue(self.send_share("M5", with_proof=False)["opened"])


class TwoOfFourTests(OpeningTests):
    t, n = 2, 4

    def test_any_two_open(self):
        self.send_share("M1")
        self.assertTrue(self.send_share("M4")["opened"])
        self.assertEqual(self.opened_file(), FILE)


class MemberProgramTests(OpeningTests):
    """member_opening.open_vault, with the member's own files in a temp folder."""

    def run_member(self, name, cheat=False):
        with mock.patch.object(keys, "DATA_DIR", self.tmp), mock.patch.object(founder_shares, "DATA_DIR", self.tmp):
            i = int(name[1:])
            founder_shares.save_share(name, i, self.shares[i - 1], self.t, self.n)
            ask = self.connect(name)
            quiet = logging.getLogger("treasury.test-opening-member")
            quiet.handlers, quiet.propagate = [logging.NullHandler()], False
            responses = []

            def send(message):
                responses.append(ask(message))

            recv = lambda: responses.pop(0)
            return open_vault(send, recv, self.member_keys[name], self.founder.public_key(), name,
                              quiet, cheat=cheat)

    def test_member_program_opens_and_cheater_is_refused(self):
        self.assertTrue(self.run_member("M1"))
        self.assertFalse(self.run_member("M3", cheat=True))
        self.assertTrue(self.run_member("M4"))
        self.assertTrue(self.run_member("M5"))
        self.assertEqual(self.opened_file(), FILE)


if __name__ == "__main__":
    unittest.main()
