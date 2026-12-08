"""Task 3.3 (Person 1): ballot collection on the server.

Ballot message (member -> server, over the encrypted channel):
    {"type": "ballot", "vote": <vote number>, "c1": "<hex>", "c2": "<hex>", "sig": "<hex>"}
sig is the member's ECDSA signature (its certificate key) on
    ballot_transcript(GROUP, member name, vote number, c1, c2)   (voting.py)
    = ["ballot", GROUP, name, vote, c1, c2]  with c1, c2 as integers.
P2's member code builds it with make_ballot(), so both sides use the same format.

For every ballot the server (server.py calls add_checked):
    0. checks the member is logged in on this connection, and the vote was opened
       by a spending request (task 3.1) and is still open (not counted yet),
    1. checks c1 and c2 are group elements and the member's signature verifies,
    2. accepts only ONE ballot per member per vote (a second one is refused),
    3. multiplies all c1 into C1 and all c2 into C2, mod p.
The server never sees a vote in the clear: it only logs ciphertexts and counts.
P3's decryption of the total asks for C1, C2 with {"type": "get-tally", "vote": n}.
"""
import threading

from .config import GROUP, P, is_group_element
from .keys import sign, verify
from .vote_manager import vote_manager
from .voting import ballot_transcript


# ---------------------------------------------------------------------------
# Format helpers (member side and server side use the same ones)
# ---------------------------------------------------------------------------

def make_ballot(private_key, member_name: str, vote_number: int, c1: int, c2: int) -> dict:
    """Member side (for P2): the signed ballot message to send to the server."""
    sig = sign(private_key, ballot_transcript(GROUP, member_name, vote_number, c1, c2))
    return {"type": "ballot", "vote": vote_number,
            "c1": format(c1, "x"), "c2": format(c2, "x"), "sig": sig}


def verify_ballot_signature(public_key, member_name: str, vote_number: int,
                            c1: int, c2: int, sig: str) -> bool:
    return verify(public_key, ballot_transcript(GROUP, member_name, vote_number, c1, c2), sig)


def _short(value: int) -> str:
    return format(value, "x")[:8]


# ---------------------------------------------------------------------------
# The ballot box
# ---------------------------------------------------------------------------

class BallotBox:
    """One ballot per member per vote, and the running products C1, C2 for each vote."""

    def __init__(self):
        self._lock = threading.Lock()
        self._ballots = {}      # vote number -> {member name: (c1, c2)}

    def add_checked(self, message: dict, member_name: str, public_key, logger,
                    weak: str | None = None, logged_in: bool = False) -> dict:
        """What the server calls: login and open-vote checks first, then add()."""
        if not logged_in:
            logger.warning("ballot from %s REJECTED: member is not logged in", member_name)
            return {"ok": False, "type": "ballot-result", "error": "log in first"}
        vote = message.get("vote") if isinstance(message, dict) else None
        if isinstance(vote, bool) or not isinstance(vote, int) or vote < 1:
            logger.warning("ballot from %s REJECTED: bad vote number %r", member_name, vote)
            return {"ok": False, "type": "ballot-result", "error": "bad vote number"}
        state = vote_manager.get_vote(vote)
        if state is None:
            logger.warning("ballot from %s REJECTED: vote %d was never opened", member_name, vote)
            return {"ok": False, "type": "ballot-result", "error": "no such vote"}
        if state.get("status") != "open":
            logger.warning("ballot from %s REJECTED: vote %d is already %s",
                           member_name, vote, state.get("status"))
            return {"ok": False, "type": "ballot-result", "error": "vote is closed"}
        return self.add(message, member_name, public_key, logger, weak=weak)

    def add(self, message: dict, member_name: str, public_key, logger,
            weak: str | None = None) -> dict:
        """Check and store one ballot (signature, one per member). Returns the reply.

        The login and open-vote checks are in add_checked(), which the server uses."""
        try:
            vote = message["vote"]
            c1 = int(message["c1"], 16)
            c2 = int(message["c2"], 16)
            sig = message.get("sig")
        except (KeyError, TypeError, ValueError):
            logger.warning("ballot from %s REJECTED: bad ballot message", member_name)
            return {"ok": False, "type": "ballot-result", "error": "bad ballot message"}

        if isinstance(vote, bool) or not isinstance(vote, int) or vote < 1:
            logger.warning("ballot from %s REJECTED: bad vote number %r", member_name, vote)
            return {"ok": False, "type": "ballot-result", "error": "bad vote number"}

        # 1a. c1 and c2 must be elements of the group.
        if not (is_group_element(c1) and is_group_element(c2)):
            logger.warning("ballot from %s (vote %d) REJECTED: c1 or c2 is not a group element",
                           member_name, vote)
            return {"ok": False, "type": "ballot-result", "error": "c1/c2 not in the group"}

        # 1b. The member's ECDSA signature on ["ballot", GROUP, name, vote, c1, c2].
        if weak == "unsigned-ballots":
            logger.warning("WEAK unsigned-ballots: ballot from %s (vote %d) accepted WITHOUT "
                           "checking a signature (attack A7 only)", member_name, vote)
        elif not isinstance(sig, str) or not verify_ballot_signature(
                public_key, member_name, vote, c1, c2, sig):
            logger.warning("ballot from %s (vote %d): signature FAILED (sig=%s), REJECTED",
                           member_name, vote, str(sig)[:8])
            return {"ok": False, "type": "ballot-result", "error": "invalid ballot signature"}
        else:
            logger.info("ballot from %s (vote %d): signature OK (sig=%s)", member_name, vote, sig[:8])

        # 2. One ballot per member per vote.
        with self._lock:
            box = self._ballots.setdefault(vote, {})
            if member_name in box:
                logger.warning("ballot from %s (vote %d) REJECTED: %s already voted in vote %d",
                               member_name, vote, member_name, vote)
                return {"ok": False, "type": "ballot-result", "error": "already voted in this vote"}
            box[member_name] = (c1, c2)
            count = len(box)
            C1, C2 = self._products(box)

        # 3. Only ciphertexts are logged, never a vote.
        logger.info("ballot from %s (vote %d) ACCEPTED: c1=%s c2=%s; %d ballot(s) so far; "
                    "C1=%s C2=%s", member_name, vote, _short(c1), _short(c2), count,
                    _short(C1), _short(C2))
        return {"ok": True, "type": "ballot-result", "vote": vote, "count": count}

    def tally(self, vote: int) -> tuple[int, int, list[str]]:
        """C1 = product of all c1, C2 = product of all c2 (mod p), and who voted."""
        with self._lock:
            box = dict(self._ballots.get(vote, {}))
        C1, C2 = self._products(box)
        return C1, C2, sorted(box)

    def tally_reply(self, message: dict, member_name: str, logger) -> dict:
        """Reply to {"type": "get-tally", "vote": n} (used by P3's decryption, task 3.4)."""
        vote = message.get("vote") if isinstance(message, dict) else None
        if isinstance(vote, bool) or not isinstance(vote, int):
            return {"ok": False, "type": "tally", "error": "bad vote number"}
        C1, C2, voters = self.tally(vote)
        if not voters:
            return {"ok": False, "type": "tally", "error": "no ballots in this vote"}
        logger.info("tally of vote %d sent to %s: %d ballot(s) from %s, C1=%s C2=%s",
                    vote, member_name, len(voters), ", ".join(voters), _short(C1), _short(C2))
        return {"ok": True, "type": "tally", "vote": vote, "count": len(voters),
                "members": voters, "C1": format(C1, "x"), "C2": format(C2, "x")}

    @staticmethod
    def _products(box: dict) -> tuple[int, int]:
        C1, C2 = 1, 1
        for c1, c2 in box.values():
            C1 = C1 * c1 % P
            C2 = C2 * c2 % P
        return C1, C2


# The server's single ballot box, shared by all connections.
ballot_box = BallotBox()