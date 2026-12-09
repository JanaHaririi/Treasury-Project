"""Milestone 1, tasks 1.6 - 1.8: registration and login (Person 3).

1.6 Registration: the member picks a login secret x_M in Z_q (not its ECDSA key)
    and sends X_M = g^x_M mod p once. The server keeps the first X_M for each name.

1.7 Interactive login:
    member -> server   R = g^k mod p        (fresh k)
    server -> member   e                    (random 128 bits)
    member -> server   z = k + e*x_M mod q
    server accepts if  g^z = R * X_M^e mod p

1.8 Non-interactive login:
    server -> member   N                    (fresh random 128 bits)
    member -> server   R = g^k, z = k + e*x_M mod q  with  e = H("login", name, X_M, R, N)
    server recomputes e, checks g^z = R * X_M^e mod p, and accepts each N only once.

It works because g^z = g^(k + e*x_M) = g^k * (g^x_M)^e = R * X_M^e.
"""
import json
import secrets

from .config import G, P, Q, is_group_element
from .encoding import H
from .keys import private_key_file, public_dir


# ---------- 1.6 Registration ----------

def new_login_secret() -> tuple[int, int]:
    """Pick x_M in Z_q and return (x_M, X_M = g^x_M mod p)."""
    x_M = secrets.randbelow(Q - 1) + 1
    return x_M, pow(G, x_M, P)


def login_secret_file(name: str):
    """runtime/data/<name>/login_secret.json, in the member's own folder."""
    return private_key_file(name).parent / "login_secret.json"


def load_or_create_login_secret(name: str) -> tuple[int, int]:
    """The member keeps the same x_M, so it registers only one X_M."""
    path = login_secret_file(name)
    if path.exists():
        x_M = int(json.loads(path.read_text())["x_M"], 16)
        return x_M, pow(G, x_M, P)
    x_M, X_M = new_login_secret()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"x_M": format(x_M, "x")}))
    return x_M, X_M


# ---------- 1.6 Public login key X_M ----------
#
# X_M = g^x_M is public by definition. It is published next to the other public
# values (public/<name>.pub, public/<name>.cert.json) so that anyone who is
# allowed to know a member's public key can read X_M without ever touching the
# private x_M in that member's own folder. Attack A3 relies on this: Mallory
# reads only the public X_M here, never login_secret.json.

def public_login_key_file(name: str):
    """runtime/data/public/<name>.login.json, holding only the public X_M."""
    return public_dir() / f"{name}.login.json"


def publish_login_key(name: str, X_M: int) -> None:
    """Write the public X_M to the shared public folder. Only the public value is stored."""
    path = public_login_key_file(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"name": name, "X_M": format(X_M, "x")}))


def load_public_login_key(name: str) -> int:
    """Read a member's public X_M from the public folder.

    Raises FileNotFoundError if it has not been published yet (the member must
    have registered at least once).
    """
    path = public_login_key_file(name)
    if not path.exists():
        raise FileNotFoundError(
            f"{path} not found: run `python -m treasury.member --name {name}` "
            f"once so its public login key X_M is published"
        )
    return int(json.loads(path.read_text())["X_M"], 16)


# ---------- 1.7 Interactive login ----------

def make_R() -> tuple[int, int]:
    """Member: fresh k and R = g^k mod p. Returns (k, R). Never reuse k."""
    k = secrets.randbelow(Q - 1) + 1
    return k, pow(G, k, P)


CHALLENGE_BITS = 128
SHORT_CHALLENGE_BITS = 4   # attack A3 (--weak short-challenge): guessable in ~16 tries


def make_challenge(short: bool = False) -> int:
    """Server: random e. 128 bits normally; only 4 bits under --weak short-challenge (attack A3)."""
    return secrets.randbits(SHORT_CHALLENGE_BITS if short else CHALLENGE_BITS)


def make_z(k: int, x_M: int, e: int) -> int:
    """Member: z = k + e*x_M mod q."""
    return (k + e * x_M) % Q


def check_login(R: int, z: int, e: int, X_M: int) -> bool:
    """Server: R must be a group element, z in Z_q, and g^z = R * X_M^e mod p."""
    if not is_group_element(R) or not 0 <= z < Q:
        return False
    return pow(G, z, P) == R * pow(X_M, e, P) % P


# ---------- 1.8 Non-interactive login ----------

def make_nonce() -> int:
    """Server: fresh random 128-bit N."""
    return secrets.randbits(128)


def login_hash(name: str, X_M: int, R: int, N: int) -> int:
    """e = H("login", name, X_M, R, N)."""
    return H("login", name, X_M, R, N, q=Q)


def make_noninteractive_login(name: str, x_M: int, X_M: int, N: int) -> tuple[int, int, int]:
    """Member: returns (R, z, e). Only R and z are sent."""
    k, R = make_R()
    e = login_hash(name, X_M, R, N)
    return R, make_z(k, x_M, e), e


def check_noninteractive_login(name: str, R: int, z: int, X_M: int, N: int) -> tuple[bool, int]:
    """Server: recompute e with its own N, then the same check. Returns (ok, e)."""
    e = login_hash(name, X_M, R, N)
    return check_login(R, z, e, X_M), e