
"""Milestone 3, Task 3.1: spending vote lifecycle and pass rule."""

import threading


class VoteManager:
    """Assign unique vote numbers and record each vote's final result."""

    def __init__(self):
        self._lock = threading.Lock()
        self._next_vote_number = 1
        self._votes = {}

    def open_vote(self, member: str, request: dict) -> int:
        """Open a vote for an accepted spending request."""
        with self._lock:
            vote_number = self._next_vote_number
            self._next_vote_number += 1

            self._votes[vote_number] = {
                "member": member,
                "request": dict(request),
                "status": "open",
                "total": None,
                "passed": None,
            }

            return vote_number

    def finalize_vote(self, vote_number: int, total: int) -> dict:
        """Record the decrypted tally. A request passes when total >= 3."""
        if (
            isinstance(vote_number, bool)
            or not isinstance(vote_number, int)
            or vote_number < 1
        ):
            return {"ok": False, "error": "invalid vote number"}

        if isinstance(total, bool) or not isinstance(total, int) or total < 0:
            return {"ok": False, "error": "invalid vote total"}

        with self._lock:
            vote = self._votes.get(vote_number)

            if vote is None:
                return {"ok": False, "error": "unknown vote"}

            if vote["status"] != "open":
                return {"ok": False, "error": "vote already finalized"}

            passed = total >= 3
            vote["status"] = "finalized"
            vote["total"] = total
            vote["passed"] = passed

            return {
                "ok": True,
                "vote": vote_number,
                "total": total,
                "passed": passed,
            }

    def get_vote(self, vote_number: int):
        """Return a copy of a vote's recorded information."""
        with self._lock:
            vote = self._votes.get(vote_number)
            return dict(vote) if vote is not None else None


vote_manager = VoteManager()
