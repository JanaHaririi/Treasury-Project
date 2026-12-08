"""Task 3.4 (Person 3): the server decrypts the vote total, exactly like opening the vault.

P1's ballot box (task 3.3) gives C1 = product of all c1 and C2 = product of all c2, so
C1 = g^(r_1 + r_2 + ...) and C2 = g^T * h^(r_1 + r_2 + ...), where T is the number of yes votes.

1. A member sends {"type": "tally-share", "vote": n, "d", "T1", "T2", "z"}: d_i = C1^(s_i)
   with the same proof as task 2.5, with C1 in place of the vault's c1.
2. The server checks it with the same proof check as the vault (task 2.6).
3. With t accepted shares, P2's combine (task 2.7) gives C2 / C1^s = g^T.
4. The server finds T by trying 0, 1, ..., number of ballots, and P4's pass rule (task 3.1)
   decides: the request passes if T is at least 3.

(C1, C2) is fixed when the first share for a vote arrives, so every share is checked
against the same C1. Only C1, C2 and the total are logged, never a single vote.
"""
import threading

from .ballot_box import ballot_box
from .commitments import commitments_from_hex, verification_key
from .config import G, P, Q
from .logging_utils import short
from .member_commitments import member_index
from .opening import combine_decryption_shares
from .opening_server import check_share
from .vote_manager import vote_manager
from . import commitments_server

_lock = threading.Lock()
decryptions = {}  # vote number -> {"C1", "C2", "voters", "accepted": {i: d_i}, "total"}


def find_total(g_T: int, most: int) -> int | None:
    """T in 0, 1, ..., most with g^T = g_T mod p, or None."""
    value = 1
    for T in range(most + 1):
        if value == g_T:
            return T
        value = value * G % P
    return None


def handle_tally_share(message: dict, name: str, pending: dict, t: int, weak, logger) -> dict:
    if not pending.get("authenticated"):
        return {"ok": False, "type": "tally-result", "error": "log in first"}
    vote = message["vote"]
    if isinstance(vote, bool) or not isinstance(vote, int):
        return {"ok": False, "type": "tally-result", "error": "bad vote number"}
    commitments_data = commitments_server.load_stored()
    if commitments_data is None:
        return {"ok": False, "type": "tally-result", "error": "no commitments on the server yet"}

    with _lock:
        state = decryptions.get(vote)
        if state is None:
            C1, C2, voters = ballot_box.tally(vote)
            if not voters:
                return {"ok": False, "type": "tally-result", "error": "no ballots in this vote"}
            state = decryptions[vote] = {"C1": C1, "C2": C2, "voters": voters, "accepted": {}, "total": None}
            logger.info("decrypting the total of vote %d: %d ballot(s) from %s, C1=%s C2=%s",
                        vote, len(voters), ", ".join(voters), short(C1), short(C2))
        if state["total"] is not None:
            return {"ok": True, "type": "tally-result", "vote": vote, "total": state["total"],
                    "message": "already decrypted"}

    i = member_index(name)
    h_i = verification_key(commitments_from_hex(commitments_data["commitments"]), i, P, Q)
    d = check_share(message, name, i, state["C1"], h_i, weak, logger)
    if d is None:
        return {"ok": False, "type": "tally-result", "error": "proof FAILED: decryption share rejected"}

    with _lock:
        state["accepted"][i] = d
        names = ", ".join(f"M{j}" for j in sorted(state["accepted"]))
        count = len(state["accepted"])
        ready = dict(state["accepted"]) if len(state["accepted"]) >= t else None
        if ready:
            state["accepted"] = {}
    if ready is None:
        logger.info("vote %d: accepted decryption shares: %s (%d of t=%d)", vote, names, count, t)
        return {"ok": True, "type": "tally-result", "vote": vote, "accepted": names, "needed": t}

    # P2's combine (task 2.7): D = product of d_i^lambda_i = C1^s, and C2 * D^-1 = g^T.
    result = combine_decryption_shares(ready, state["C2"], t, P, Q)
    lambdas = " ".join(f"lambda{j}={short(lam)}" for j, lam in result.lambdas.items())
    logger.info("vote %d: S={%s}, %s, D = C1^s = %s, C2 * D^-1 = g^T = %s",
                vote, ", ".join(str(j) for j in result.S), lambdas, short(result.D), short(result.m))
    T = find_total(result.m, len(state["voters"]))
    if T is None:
        logger.warning("vote %d: g^T is not g^0 ... g^%d: a decryption share or a ballot is wrong, "
                       "total NOT found", vote, len(state["voters"]))
        return {"ok": True, "type": "tally-result", "vote": vote, "total": None}

    state["total"] = T
    outcome = vote_manager.finalize_vote(vote, T)  # P4's pass rule (task 3.1)
    if outcome.get("ok"):
        logger.info("vote %d: total T=%d yes out of %d ballot(s): request %s (passes if T >= 3)",
                    vote, T, len(state["voters"]), "PASSED" if outcome["passed"] else "REJECTED")
    else:
        logger.warning("vote %d: total T=%d yes out of %d ballot(s), but the vote could not be "
                       "finalized: %s", vote, T, len(state["voters"]), outcome.get("error"))
    return {"ok": True, "type": "tally-result", "vote": vote, "total": T,
            "ballots": len(state["voters"]), "passed": outcome.get("passed")}
