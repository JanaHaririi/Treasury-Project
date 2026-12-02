"""Task 2.2 (Person 1): the founder's signed commitments.

Format (all big numbers as lowercase hex):
    {"group": GROUP, "t": t, "n": n, "commitments": ["<C0 hex>", "<C1 hex>", ...],
     "sig": founder ECDSA signature on canonical_json of the other four fields}

The founder writes it to runtime/data/public/commitments.json (public: no secrets in it).
Anyone who has founder.pub checks it with verify_signed_commitments().
"""
import json
from pathlib import Path

from .commitments import commitments_from_hex, commitments_to_hex
from .config import GROUP, is_group_element
from .keys import public_dir, sign, verify


def commitments_file() -> Path:
    return public_dir() / "commitments.json"


def sign_commitments(founder_private_key, commitments: list[int], t: int, n: int) -> dict:
    data = {"group": GROUP, "t": t, "n": n, "commitments": commitments_to_hex(commitments)}
    data["sig"] = sign(founder_private_key, data)
    return data


def save_signed_commitments(data: dict) -> Path:
    path = commitments_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def load_signed_commitments() -> dict:
    return json.loads(commitments_file().read_text(encoding="utf-8"))


def verify_signed_commitments(data: dict, founder_public_key) -> list[int]:
    """Check the founder's signature, the GROUP and every C_j. Returns [C0, C1, ...].
    Raises ValueError if anything is wrong."""
    fields = {"group", "t", "n", "commitments", "sig"}
    if not isinstance(data, dict) or set(data) != fields:
        raise ValueError("commitments: wrong fields")
    unsigned = {k: data[k] for k in ("group", "t", "n", "commitments")}
    if not verify(founder_public_key, unsigned, data["sig"]):
        raise ValueError("commitments: founder signature FAILED")
    if data["group"] != GROUP:
        raise ValueError(f"commitments: group FAILED (got {data['group']}, expected {GROUP})")
    commitments = commitments_from_hex(data["commitments"])
    if len(commitments) != data["t"]:
        raise ValueError("commitments: need exactly t of them")
    if not all(is_group_element(C) for C in commitments):
        raise ValueError("commitments: a C_j is not a valid group element")
    return commitments