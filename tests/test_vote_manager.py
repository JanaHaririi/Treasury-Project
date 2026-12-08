
import pytest

from treasury.vote_manager import VoteManager


def test_vote_numbers_are_unique_and_increment():
    manager = VoteManager()

    first = manager.open_vote("M1", {"amount": 50, "reason": "pizza"})
    second = manager.open_vote("M2", {"amount": 100, "reason": "books"})

    assert first == 1
    assert second == 2


def test_vote_passes_when_total_is_three():
    manager = VoteManager()
    vote = manager.open_vote("M1", {"amount": 50})

    result = manager.finalize_vote(vote, 3)

    assert result == {
        "ok": True,
        "vote": vote,
        "total": 3,
        "passed": True,
    }


def test_vote_fails_when_total_is_below_three():
    manager = VoteManager()
    vote = manager.open_vote("M1", {"amount": 50})

    result = manager.finalize_vote(vote, 2)

    assert result["ok"] is True
    assert result["passed"] is False


def test_vote_fails_when_total_is_zero():
    manager = VoteManager()
    vote = manager.open_vote("M1", {"amount": 50})

    result = manager.finalize_vote(vote, 0)

    assert result["ok"] is True
    assert result["passed"] is False


def test_unknown_vote_is_rejected():
    manager = VoteManager()

    result = manager.finalize_vote(99, 3)

    assert result == {"ok": False, "error": "unknown vote"}


def test_vote_cannot_be_finalized_twice():
    manager = VoteManager()
    vote = manager.open_vote("M1", {"amount": 50})

    manager.finalize_vote(vote, 3)
    result = manager.finalize_vote(vote, 2)

    assert result == {"ok": False, "error": "vote already finalized"}


@pytest.mark.parametrize("total", [-1, True, 3.5, "3", None])
def test_invalid_totals_are_rejected(total):
    manager = VoteManager()
    vote = manager.open_vote("M1", {"amount": 50})

    result = manager.finalize_vote(vote, total)

    assert result == {"ok": False, "error": "invalid vote total"}


@pytest.mark.parametrize("vote_number", [0, -1, True, 1.5, "1", None])
def test_invalid_vote_numbers_are_rejected(vote_number):
    manager = VoteManager()

    result = manager.finalize_vote(vote_number, 3)

    assert result == {"ok": False, "error": "invalid vote number"}


def test_get_vote_returns_recorded_information():
    manager = VoteManager()
    vote = manager.open_vote("M1", {"amount": 50})

    manager.finalize_vote(vote, 3)
    result = manager.get_vote(vote)

    assert result["member"] == "M1"
    assert result["status"] == "finalized"
    assert result["total"] == 3
    assert result["passed"] is True


def test_get_vote_returns_none_for_unknown_vote():
    manager = VoteManager()

    assert manager.get_vote(99) is None
