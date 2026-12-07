"""Task 3.3 tests: ballot collection."""
import logging
import secrets
import unittest

from treasury.ballot_box import BallotBox, make_ballot
from treasury.config import G, P, Q
from treasury.keys import generate_keypair

LOG = logging.getLogger("test-ballots")
LOG.addHandler(logging.NullHandler())


def encrypt(v: int, h: int) -> tuple[int, int]:
    """Test helper: (g^r, g^v * h^r) like P2's ballots."""
    r = 1 + secrets.randbelow(Q - 1)
    return pow(G, r, P), pow(G, v, P) * pow(h, r, P) % P


class BallotBoxTests(unittest.TestCase):
    def setUp(self):
        self.s = 1 + secrets.randbelow(Q - 1)
        self.h = pow(G, self.s, P)
        self.keys = {f"M{i}": generate_keypair() for i in range(1, 6)}
        self.box = BallotBox()

    def ballot(self, name, v, vote=1, signer=None):
        c1, c2 = encrypt(v, self.h)
        return make_ballot(signer or self.keys[name], name, vote, c1, c2)

    def add(self, name, message, weak=None):
        return self.box.add(message, name, self.keys[name].public_key(), LOG, weak=weak)

    def test_five_ballots_multiply_to_the_total(self):
        votes = {"M1": 1, "M2": 0, "M3": 1, "M4": 1, "M5": 0}
        for name, v in votes.items():
            self.assertTrue(self.add(name, self.ballot(name, v))["ok"])
        C1, C2, voters = self.box.tally(1)
        self.assertEqual(voters, sorted(votes))
        # C2 / C1^s = g^(sum of votes): the total is 3
        self.assertEqual(C2 * pow(C1, -self.s, P) % P, pow(G, 3, P))

    def test_one_ballot_per_member_per_vote(self):
        self.assertTrue(self.add("M1", self.ballot("M1", 1))["ok"])
        reply = self.add("M1", self.ballot("M1", 1))
        self.assertFalse(reply["ok"])
        self.assertEqual(self.box.tally(1)[2], ["M1"])

    def test_same_member_can_vote_in_another_vote(self):
        self.assertTrue(self.add("M1", self.ballot("M1", 1, vote=1))["ok"])
        self.assertTrue(self.add("M1", self.ballot("M1", 0, vote=2))["ok"])

    def test_signature_by_another_key_refused(self):
        bad = self.ballot("M1", 1, signer=generate_keypair())
        self.assertFalse(self.add("M1", bad)["ok"])

    def test_ballot_signed_for_another_member_refused(self):
        # M2's real ballot, but sent on M1's connection
        self.assertFalse(self.add("M1", self.ballot("M2", 1))["ok"])

    def test_changed_c2_refused(self):
        message = self.ballot("M1", 0)
        message["c2"] = format(int(message["c2"], 16) * G % P, "x")  # turns a 0 into a 1
        self.assertFalse(self.add("M1", message)["ok"])

    def test_changed_vote_number_refused(self):
        message = self.ballot("M1", 1, vote=1)
        message["vote"] = 2
        self.assertFalse(self.add("M1", message)["ok"])

    def test_not_group_element_refused(self):
        message = make_ballot(self.keys["M1"], "M1", 1, P - 1, 5)
        self.assertFalse(self.add("M1", message)["ok"])

    def test_missing_signature_refused(self):
        message = self.ballot("M1", 1)
        del message["sig"]
        self.assertFalse(self.add("M1", message)["ok"])

    def test_weak_unsigned_ballots_accepts_without_signature(self):
        message = self.ballot("M1", 1, signer=generate_keypair())
        self.assertTrue(self.add("M1", message, weak="unsigned-ballots")["ok"])

    def test_tally_reply(self):
        self.add("M1", self.ballot("M1", 1))
        reply = self.box.tally_reply({"type": "get-tally", "vote": 1}, "M1", LOG)
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["count"], 1)
        self.assertFalse(self.box.tally_reply({"type": "get-tally", "vote": 9}, "M1", LOG)["ok"])


if __name__ == "__main__":
    unittest.main()