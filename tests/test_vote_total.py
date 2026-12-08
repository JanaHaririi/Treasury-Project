"""Task 3.4 tests: decrypting the vote total with checked decryption shares, inside the real server code."""
import argparse
import logging
import secrets
import socket
import threading
import unittest

from treasury import commitments_server, login, opening_server, tally_server
from treasury import server as server_program
from treasury.ballot_box import ballot_box, make_ballot
from treasury.certificates import create_certificate
from treasury.channel import open_channel
from treasury.commitments import make_commitments, verification_key
from treasury.config import G, P, Q
from treasury.framing import recv_frame, recv_json, send_frame, send_json
from treasury.handshake import member_handshake
from treasury.keys import generate_keypair, public_key_pem
from treasury.opening import make_decryption_share
from treasury.sharing import make_shares
from treasury.signed_commitments import sign_commitments
from treasury.vote_manager import vote_manager


class LogLines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


class FindTotalTests(unittest.TestCase):
    def test_finds_each_total(self):
        for T in range(6):
            self.assertEqual(tally_server.find_total(pow(G, T, P), 5), T)

    def test_not_a_small_power(self):
        self.assertIsNone(tally_server.find_total(pow(G, 6, P), 5))
        self.assertIsNone(tally_server.find_total(G * 7 % P, 5))


class VoteTotalTests(unittest.TestCase):
    t, n, weak = 3, 5, None

    def setUp(self):
        server_program.registered.clear()
        server_program.ledger.clear()
        server_program.last_sequences.clear()
        tally_server.decryptions.clear()
        ballot_box._ballots.clear()
        self.addCleanup(setattr, commitments_server, "_stored", None)

        self.founder = generate_keypair()
        self.server_key = generate_keypair()
        self.keys = {f"M{i}": generate_keypair() for i in range(1, self.n + 1)}
        self.login_secrets = {name: login.new_login_secret() for name in self.keys}
        cert = lambda name, key: create_certificate(self.founder, name, public_key_pem(key)).to_dict()
        self.server_cert = cert("server", self.server_key)
        self.certs = {name: cert(name, key) for name, key in self.keys.items()}

        coefficients, self.shares = make_shares(secrets.randbelow(Q), self.t, self.n, Q)
        self.commitments = make_commitments(coefficients, P, G)
        self.h = self.commitments[0]
        commitments_server._stored = sign_commitments(self.founder, self.commitments, self.t, self.n)
        self.vote = vote_manager.open_vote("M1", {"amount": 50, "reason": "pizza"})

        self.logger = logging.getLogger(f"treasury.test-total-{id(self)}")
        self.logger.handlers, self.logger.propagate = [], False
        self.logger.setLevel(logging.INFO)
        self.log = LogLines()
        self.logger.addHandler(self.log)

    def cast(self, votes: dict):
        """Ballots as in P2's task 3.2: c1 = g^r, c2 = g^v * h^r, signed, into P1's ballot box."""
        for name, v in votes.items():
            r = 1 + secrets.randbelow(Q - 1)
            ballot = make_ballot(self.keys[name], name, self.vote, pow(G, r, P), pow(G, v, P) * pow(self.h, r, P) % P)
            self.assertTrue(ballot_box.add(ballot, name, self.keys[name].public_key(), self.logger)["ok"])

    def connect(self, name):
        """Real serve_connection, then register and log in. Returns ask(message) -> reply."""
        member_sock, server_sock = socket.socketpair()
        identity = (self.server_key, self.server_cert, self.founder.public_key())
        args = argparse.Namespace(weak=self.weak, n=self.n, t=self.t)
        thread = threading.Thread(target=server_program.serve_connection,
                                  args=(server_sock, "test", identity, args, self.logger))
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(member_sock.close)
        result = member_handshake(lambda v: send_json(member_sock, v), lambda: recv_json(member_sock),
                                  name, self.keys[name], self.certs[name], self.founder.public_key())
        channel = open_channel(result, "member", lambda d: send_frame(member_sock, d),
                               lambda: recv_frame(member_sock))
        ask = lambda message: (channel.send(message), channel.recv())[1]
        x_M, X_M = self.login_secrets[name]
        ask({"type": "register", "X_M": format(X_M, "x")})
        k, R = login.make_R()
        e = int(ask({"type": "login", "R": format(R, "x")})["e"], 16)
        self.assertTrue(ask({"type": "login-z", "z": format(login.make_z(k, x_M, e), "x")})["ok"])
        return ask

    def send_share(self, name, cheat=False, with_proof=True):
        i = int(name[1:])
        ask = self.connect(name)
        C1 = int(ask({"type": "get-tally", "vote": self.vote})["C1"], 16)
        h_i = verification_key(self.commitments, i, P, Q)
        message = make_decryption_share(self.shares[i - 1], i, C1, h_i)
        if not with_proof:
            message = {"d": message["d"]}
        if cheat:
            message["d"] = message["d"] * G % P
        return ask({"type": "tally-share", "vote": self.vote, **{k: format(v, "x") for k, v in message.items()}})


class SecureTotalTests(VoteTotalTests):
    def test_three_yes_passes(self):
        self.cast({"M1": 1, "M2": 0, "M3": 1, "M4": 1, "M5": 0})
        self.assertNotIn("total", self.send_share("M1"))
        self.assertNotIn("total", self.send_share("M3"))
        reply = self.send_share("M5")
        self.assertEqual((reply["total"], reply["passed"]), (3, True))
        self.assertTrue(vote_manager.get_vote(self.vote)["passed"])

    def test_two_yes_is_rejected(self):
        self.cast({"M1": 0, "M2": 1, "M3": 0, "M4": 1, "M5": 0})
        self.send_share("M2")
        self.send_share("M4")
        reply = self.send_share("M5")
        self.assertEqual((reply["total"], reply["passed"]), (2, False))

    def test_every_total_from_0_to_5(self):
        for T in range(6):
            with self.subTest(T=T):
                self.vote = vote_manager.open_vote("M1", {"amount": T, "reason": "test"})
                self.cast({f"M{i}": int(i <= T) for i in range(1, 6)})
                self.send_share("M1")
                self.send_share("M2")
                self.assertEqual(self.send_share("M3")["total"], T)

    def test_cheating_share_rejected_and_another_member_used(self):
        self.cast({"M1": 1, "M2": 1, "M3": 1, "M4": 0, "M5": 1})
        self.send_share("M1")
        self.assertFalse(self.send_share("M3", cheat=True)["ok"])
        self.assertTrue(any("FAILED, M3 rejected" in line for line in self.log.lines))
        self.send_share("M5")
        self.assertEqual(self.send_share("M2")["total"], 4)

    def test_two_shares_are_not_enough(self):
        self.cast({"M1": 1, "M2": 1})
        self.send_share("M1")
        self.assertNotIn("total", self.send_share("M2"))

    def test_log_never_shows_a_vote(self):
        self.cast({"M1": 1, "M2": 0, "M3": 1})
        for name in ("M1", "M2", "M3"):
            self.send_share(name)
        joined = "\n".join(self.log.lines)
        self.assertIn("total T=2 yes out of 3 ballot(s)", joined)
        self.assertNotRegex(joined, r"\bv\s*=\s*[01]\b")

    def test_no_ballots_yet(self):
        ask = self.connect("M1")
        reply = ask({"type": "tally-share", "vote": self.vote, "d": "4", "T1": "4", "T2": "4", "z": "1"})
        self.assertEqual(reply["error"], "no ballots in this vote")

    def test_not_logged_in(self):
        reply = tally_server.handle_tally_share({"vote": self.vote, "d": "4"}, "M1", {}, 3, None, self.logger)
        self.assertEqual(reply["error"], "log in first")


class WeakNoProofTotalTests(VoteTotalTests):
    weak = "no-proof"

    def test_cheating_share_breaks_the_total(self):
        self.cast({"M1": 1, "M2": 0, "M3": 1, "M4": 1, "M5": 0})
        self.send_share("M1", with_proof=False)
        self.send_share("M3", with_proof=False, cheat=True)
        self.assertIsNone(self.send_share("M5", with_proof=False)["total"])
        self.assertTrue(any("total NOT found" in line for line in self.log.lines))


class TwoOfFourTotalTests(VoteTotalTests):
    t, n = 2, 4

    def test_any_two_decrypt(self):
        self.cast({"M1": 1, "M2": 1, "M3": 1, "M4": 0})
        self.send_share("M4")
        self.assertEqual(self.send_share("M2")["total"], 3)


if __name__ == "__main__":
    unittest.main()
