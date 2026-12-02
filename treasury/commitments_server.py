"""Task 2.2 (Person 1): the server keeps the founder's signed commitments and gives
them to every member.

- The founder uploads them once:  python -m treasury.founder_upload
  The server accepts them only if the founder's signature verifies (founder.pub),
  and keeps them in its own file runtime/data/server/commitments.json.
- A member asks for them after the handshake with {"type": "get-commitments"}
  and checks the founder's signature itself (member_commitments.py).
The commitments are public, so no secret is ever stored or sent here.
"""
import json
import threading

from .config import DATA_DIR
from .signed_commitments import verify_signed_commitments

_lock = threading.Lock()
_stored = None


def server_commitments_file():
    return DATA_DIR / "server" / "commitments.json"


def _short(value) -> str:
    return format(value, "x")[:8] if isinstance(value, int) else str(value)[:8]


def handle_upload(message: dict, founder_public_key, logger) -> dict:
    """The founder's {"type": "upload-commitments", "data": {...signed commitments...}}."""
    global _stored
    data = message.get("data") if isinstance(message, dict) else None
    try:
        commitments = verify_signed_commitments(data, founder_public_key)
    except ValueError as exc:
        logger.warning("upload of commitments REJECTED: %s", exc)
        return {"ok": False, "error": str(exc)}
    path = server_commitments_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    with _lock:
        _stored = data
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    logger.info("commitments from the founder: founder signature OK (sig=%s), t=%d, "
                "C0=%s, stored in %s", data["sig"][:8], data["t"], _short(commitments[0]), path)
    return {"ok": True, "type": "commitments-stored", "t": data["t"]}


def load_stored():
    """The stored signed commitments, or None if the founder has not uploaded them yet."""
    global _stored
    with _lock:
        if _stored is None and server_commitments_file().exists():
            _stored = json.loads(server_commitments_file().read_text(encoding="utf-8"))
        return _stored


def get_commitments_reply(name: str, logger) -> dict:
    """A member's {"type": "get-commitments"}: send the founder-signed commitments."""
    data = load_stored()
    if data is None:
        logger.warning("commitments requested by %s: none uploaded yet", name)
        return {"ok": False, "error": "no commitments yet: run python -m treasury.founder_upload"}
    logger.info("commitments sent to %s: t=%d, C0=%s, founder sig=%s",
                name, data["t"], data["commitments"][0][:8], data["sig"][:8])
    return {"ok": True, "type": "commitments", "data": data}