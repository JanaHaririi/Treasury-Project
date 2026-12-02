
"""Milestone 1 signed requests and sequence-number replay protection."""

from .keys import sign, verify


def request_transcript(group: str, name: str, seq: int, op: str, body: dict) -> list:
    """The exact values covered by a member's ECDSA signature."""
    return ["request", group, name, seq, op, body]


def sign_request(private_key, group: str, name: str, seq: int, op: str, body: dict) -> dict:
    """Create a signed request."""
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise ValueError("seq must be a positive integer")

    if not isinstance(op, str) or not op:
        raise ValueError("op must be a non-empty string")

    if not isinstance(body, dict):
        raise ValueError("body must be a dictionary")

    transcript = request_transcript(group, name, seq, op, body)

    return {
        "op": op,
        "seq": seq,
        "body": body,
        "sig": sign(private_key, transcript)
    }


def verify_request(public_key, request: dict, last_sequence: int, group: str, name: str) -> bool:
    """Verify signature and reject replayed sequence numbers."""

    if not isinstance(request, dict):
        return False

    op = request.get("op")
    seq = request.get("seq")
    body = request.get("body")
    signature = request.get("sig")

    if not isinstance(op, str) or not op:
        return False

    if isinstance(seq, bool) or not isinstance(seq, int) or seq <= last_sequence:
        return False

    if not isinstance(body, dict) or not isinstance(signature, str):
        return False

    transcript = request_transcript(group, name, seq, op, body)

    return verify(public_key, transcript, signature)
