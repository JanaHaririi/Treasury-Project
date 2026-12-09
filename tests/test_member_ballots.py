"""Task 3.2 tests: encrypted yes/no ballots, signed and sent by a member over the real server."""
import argparse
import logging
import secrets
import socket
import threading
import unittest

from treasury import commitments_server, login, tally_server
from treasury import server as server_program
from treasury.ballot_box import ballot_box, make_ballot
from treasury.certificates import create_certificate
from treasury.channel import open_channel
from treasury.commitments import make_commitments, verification_key
from treasury.config import G, GROUP, P, Q
from treasury.framing import recv_frame, recv_json, send_frame, send_json
from treasury.handshake import member_handshake
from treasury.keys import generate_keypair, public_key_pem, verify
from treasury.member_ballot import cast_ballot
from treasury.opening import make_decryption_share
from treasury.sharing import make_shares
from treasury.signed_commitments import sign_commitments
from treasury.vote_manager import vote_manager
from treasury.voting import ballot_transcript, encrypt_vote, verify_ballot


class LogLines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


def new_logger(tag):
    logger = logging.getLogger(f"treasury.test-ballots-{tag}-{secrets.token_hex(4)}")
    logger.handlers, logger.propagate = [], False
    logger.setLevel(logging.INFO)
    lines = LogLines()
    logger.addHandler(lines)
    return logger, lines


# ---------------------------------------------------------------------------
# encrypt_vote and verify_ballot on their own
# ---------------------------------------------------------------------------

class EncryptVoteTests(unittest.TestCase):
    def setUp(self):
        self.s = 1 + secrets.randbelow(Q - 1)
        self.h = pow(G, self.s, P)

    def decrypt(self, c1, c2):
        """c2 / c1^s = g^v."""
        return c2 * pow(c1, -self.s, P) % P

    def test_yes_and_no_decrypt_to_g_power_v(self):
        for v in (0, 1):
            with self.subTest(v=v):
                c1, c2 = encrypt_vote(v, self.h, P, Q, G)
                self.assertEqual(self.decrypt(c1, c2), pow(G, v, P))

    def test_ciphertexts_are_group_elements(self):
        for v in (0, 1):
            c1, c2 = encrypt_vote(v, self.h, P, Q, G)
            for c in (c1, c2):
                self.assertTrue(1 < c < P and pow(c, Q, P) == 1)

    def test_fresh_r_every_time(self):
        # Same vote twice gives different ciphertexts, so equal votes cannot be spotted.
        self.assertNotEqual(encrypt_vote(1, self.h, P, Q, G), encrypt_vote(1, self.h, P, Q, G))

    def test_yes_and_no_look_alike(self):
        # Without s, a "no" is not g^0 = 1 in c2 (the h^r mask hides it).
        c1, c2 = encrypt_vote(0, self.h, P, Q, G)
        self.assertNotEqual(c2, 1)

    def test_product_of_ballots_decrypts_to_the_total(self):
        votes = [1, 0, 1, 1, 0]
        C1, C2 = 1, 1
        for v in votes:
            c1, c2 = encrypt_vote(v, self.h, P, Q, G)
            C1, C2 = C1 * c1 % P, C2 * c2 % P
        self.assertEqual(self.decrypt(C1, C2), pow(G, sum(votes), P))

    def test_only_0_or_1_allowed(self):
        for bad in (2, -1, True, False, "1", None):
            with self.subTest(vote=bad):
                with self.assertRaises(ValueError):
                    encrypt_vote(bad, self.h, P, Q, G)

    def test_bad_public_key_refused(self):
        for bad in (0, 1, P, P - 1, P + 4):   # P - 1 has order 2: not in the subgroup
            with self.subTest(h=bad):
                with self.assertRaises(ValueError):
                    encrypt_vote(1, bad, P, Q, G)


class VerifyBallotTests(unittest.TestCase):
    def setUp(self):
        self.key = generate_keypair()
        self.h = pow(G, 1 + secrets.randbelow(Q - 1), P)
        self.c1, self.c2 = encrypt_vote(1, self.h, P, Q, G)
        self.message = make_ballot(self.key, "M1", 1, self.c1, self.c2)

    def check(self, name="M1", vote=1, c1=None, c2=None, key=None, sig=None):
        return verify_ballot((key or self.key).public_key(), name, vote,
                             c1 or self.c1, c2 or self.c2, sig or self.message["sig"], P, Q)

    def test_signed_transcript_is_the_agreed_format(self):
        transcript = ["ballot", GROUP, "M1", 1, self.c1, self.c2]
        self.assertEqual(ballot_transcript(GROUP, "M1", 1, self.c1, self.c2), transcript)
        self.assertTrue(verify(self.key.public_key(), transcript, self.message["sig"]))

    def test_message_format(self):
        self.assertEqual(self.message["type"], "ballot")
        self.assertEqual(self.message["vote"], 1)
        self.assertEqual(int(self.message["c1"], 16), self.c1)
        self.assertEqual(int(self.message["c2"], 16), self.c2)

    def test_valid_ballot(self):
        self.assertTrue(self.check())

    def test_changed_c2_fails(self):
        self.assertFalse(self.check(c2=self.c2 * G % P))

    def test_other_member_name_fails(self):
        self.assertFalse(self.check(name="M2"))

    def test_other_vote_number_fails(self):
        self.assertFalse(self.check(vote=2))

    def test_other_key_fails(self):
        self.assertFalse(self.check(key=generate_keypair()))

    def test_not_a_group_element_fails(self):
        self.assertFalse(self.check(c1=P - 1))


# ---------------------------------------------------------------------------
# cast_ballot over the encrypted channel, into the real server
# ---------------------------------------------------------------------------

class CastBallotTests(unittest.TestCase):
    t, n = 3, 5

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

        self.secret = secrets.randbelow(Q)
        coefficients, self.shares = make_shares(self.secret, self.t, self.n, Q)
        self.commitments = make_commitments(coefficients, P, G)
        commitments_server._stored = sign_commitments(self.founder, self.commitments, self.t, self.n)
        self.vote = vote_manager.open_vote("M1", {"amount": 50, "reason": "pizza"})

        self.server_log, self.server_lines = new_logger("server")
        self.member_log, self.member_lines = new_logger("member")

    def connect(self, name):
        """Real serve_connection, handshake, encrypted channel, register and log in."""
        member_sock, server_sock = socket.socketpair()
        identity = (self.server_key, self.server_cert, self.founder.public_key())
        args = argparse.Namespace(weak=None, n=self.n, t=self.t)
        thread = threading.Thread(target=server_program.serve_connection,
                                  args=(server_sock, "test", identity, args, self.server_log))
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(member_sock.close)
        result = member_handshake(lambda v: send_json(member_sock, v), lambda: recv_json(member_sock),
                                  name, self.keys[name], self.certs[name], self.founder.public_key())
        channel = open_channel(result, "member", lambda d: send_frame(member_sock, d),
                               lambda: recv_frame(member_sock))
        send, recv = channel.send, channel.recv
        ask = lambda message: (send(message), recv())[1]
        x_M, X_M = self.login_secrets[name]
        ask({"type": "register", "X_M": format(X_M, "x")})
        k, R = login.make_R()
        e = int(ask({"type": "login", "R": format(R, "x")})["e"], 16)
        self.assertTrue(ask({"type": "login-z", "z": format(login.make_z(k, x_M, e), "x")})["ok"])
        return send, recv

    def cast(self, name, v, vote=None):
        send, recv = self.connect(name)
        return cast_ballot(send, recv, self.keys[name], self.founder.public_key(), name,
                           vote or self.vote, v, self.member_log)

    def test_five_ballots_reach_the_box_and_multiply_to_the_total(self):
        votes = {"M1": 1, "M2": 0, "M3": 1, "M4": 1, "M5": 0}
        for name, v in votes.items():
            self.assertTrue(self.cast(name, v))
        C1, C2, voters = ballot_box.tally(self.vote)
        self.assertEqual(voters, sorted(votes))
        self.assertEqual(C2 * pow(C1, -self.secret, P) % P, pow(G, 3, P))

    def test_second_ballot_from_same_member_refused(self):
        self.assertTrue(self.cast("M1", 1))
        self.assertFalse(self.cast("M1", 0))
        self.assertEqual(ballot_box.tally(self.vote)[2], ["M1"])

    def test_same_member_votes_in_two_votes(self):
        other = vote_manager.open_vote("M2", {"amount": 10, "reason": "coffee"})
        self.assertTrue(self.cast("M1", 1))
        self.assertTrue(self.cast("M1", 0, vote=other))

    def test_bad_vote_number_not_sent(self):
        send, recv = self.connect("M1")
        self.assertFalse(cast_ballot(send, recv, self.keys["M1"], self.founder.public_key(),
                                     "M1", 0, 1, self.member_log))
        self.assertEqual(ballot_box.tally(self.vote)[2], [])

    def test_commitments_signed_by_someone_else_refused(self):
        # A fake h would let its owner read every vote: the member must refuse it.
        commitments_server._stored = sign_commitments(generate_keypair(), self.commitments, self.t, self.n)
        self.assertFalse(self.cast("M1", 1))
        self.assertEqual(ballot_box.tally(self.vote)[2], [])

    def test_no_commitments_on_server(self):
        commitments_server._stored = None
        self.assertFalse(self.cast("M1", 1))

    def test_logs_never_show_a_vote(self):
        for name, v in {"M1": 1, "M2": 0, "M3": 1}.items():
            self.cast(name, v)
        for lines in (self.server_lines.lines, self.member_lines.lines):
            joined = "\n".join(lines)
            self.assertNotRegex(joined, r"\bv\s*=\s*[01]\b")
            self.assertNotRegex(joined, r"(?i)\b(yes|no)\b")
        self.assertTrue(any("ACCEPTED" in line for line in self.server_lines.lines))

    def test_ballots_then_threshold_decryption_gives_the_total(self):
        """3.2 -> 3.3 -> 3.4: real ballots from cast_ballot, then t decryption shares."""
        for name, v in {"M1": 1, "M2": 1, "M3": 0, "M4": 1, "M5": 1}.items():
            self.assertTrue(self.cast(name, v))
        reply = None
        for name in ("M1", "M3", "M5"):
            i = int(name[1:])
            send, recv = self.connect(name)
            send({"type": "get-tally", "vote": self.vote})
            C1 = int(recv()["C1"], 16)
            share = make_decryption_share(self.shares[i - 1], i, C1,
                                          verification_key(self.commitments, i, P, Q))
            send({"type": "tally-share", "vote": self.vote,
                  **{k: format(v, "x") for k, v in share.items()}})
            reply = recv()
        self.assertEqual((reply["total"], reply["passed"]), (4, True))


    # --- Fix 3.3: ballots need a login and an open vote; Fix 1.9: increasing seq ---

    def connect_no_login(self, name):
        """Handshake + encrypted channel, but WITHOUT registering or logging in."""
        member_sock, server_sock = socket.socketpair()
        identity = (self.server_key, self.server_cert, self.founder.public_key())
        args = argparse.Namespace(weak=None, n=self.n, t=self.t)
        thread = threading.Thread(target=server_program.serve_connection,
                                  args=(server_sock, "test", identity, args, self.server_log))
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(member_sock.close)
        result = member_handshake(lambda v: send_json(member_sock, v), lambda: recv_json(member_sock),
                                  name, self.keys[name], self.certs[name], self.founder.public_key())
        channel = open_channel(result, "member", lambda d: send_frame(member_sock, d),
                               lambda: recv_frame(member_sock))
        return channel.send, channel.recv

    def test_ballot_without_login_is_refused(self):
        send, recv = self.connect_no_login("M1")
        send(make_ballot(self.keys["M1"], "M1", self.vote, pow(G, 2, P), pow(G, 3, P)))
        reply = recv()
        self.assertFalse(reply["ok"])
        self.assertEqual(reply.get("error"), "log in first")
        self.assertEqual(ballot_box.tally(self.vote)[2], [])

    def test_ballot_for_an_unopened_vote_is_refused(self):
        # vote number 999999 was never opened
        self.assertFalse(self.cast("M1", 1, vote=999999))
        self.assertEqual(ballot_box.tally(999999)[2], [])

    def test_ballot_for_a_closed_vote_is_refused(self):
        vote_manager.finalize_vote(self.vote, 3)   # close the vote
        self.assertFalse(self.cast("M1", 1))
        self.assertEqual(ballot_box.tally(self.vote)[2], [])

    def test_two_signed_requests_use_increasing_seq(self):
        # Fix 1.9: the second signed request must use a higher seq than the first.
        # When seq was hard-coded to 1, the server rejected the second request.
        import tempfile
        from pathlib import Path
        from unittest import mock
        from treasury import keys, member as member_program
        send, recv = self.connect("M1")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(keys, "DATA_DIR", Path(tmp)):
            (Path(tmp) / "M1").mkdir()
            ok1 = member_program.send_signed_request(send, recv, self.keys["M1"], "M1", self.member_log)
            ok2 = member_program.send_signed_request(send, recv, self.keys["M1"], "M1", self.member_log)
        self.assertTrue(ok1)
        self.assertTrue(ok2)


if __name__ == "__main__":
    unittest.main()