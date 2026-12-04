"""Task 2.5 (Person 3): a member asks to open the vault and sends its decryption share.

Run (server running, founder setup done, see README):
    python -m treasury.member --name M1 --open-vault
    python -m treasury.member --name M3 --open-vault --cheat           (A5: M3 sends d3 * g)
    python -m treasury.member --name M1 --open-vault --weak no-proof   (A5: no proof is sent)

Steps after login:
    1. signed request {"op": "open-vault"} (task 1.9 format)
    2. c1 from the founder-signed vault, h_i from the founder-signed commitments
    3. d_i = c1^(s_i) and the proof (opening.make_decryption_share), sent to the server
s_i is read from this member's own share file and never logged or sent.
"""
import json

from .commitments import verification_key
from .config import G, GROUP, P, Q
from .founder_shares import load_share
from .keys import private_key_file
from .logging_utils import short
from .member_commitments import fetch_commitments, member_index
from .opening import make_decryption_share
from .requests import sign_request
from .vault import VaultError, fetch_vault


def next_seq(name: str) -> int:
    """Signed requests need a larger seq every time: keep the last one in runtime/data/<name>/seq.json.
    Starts at 2 so it never clashes with the seq 1 of the example spend request."""
    path = private_key_file(name).parent / "seq.json"
    last = json.loads(path.read_text())["seq"] if path.exists() else 1
    path.write_text(json.dumps({"seq": last + 1}))
    return last + 1


def open_vault(send, recv, own_key, founder_pub, name: str, logger, weak=None, cheat=False) -> bool:
    # 1. Signed request to open the vault.
    seq = next_seq(name)
    send({"type": "request", "request": sign_request(own_key, GROUP, name, seq, "open-vault", {})})
    reply = recv()
    if not reply or not reply.get("ok"):
        logger.error("open-vault request (seq %d) rejected: %s", seq, reply)
        return False
    logger.info("open-vault request sent (signed, seq %d): accepted", seq)

    # 2. c1 and h_i, both signed by the founder.
    try:
        c1 = fetch_vault(send, recv, founder_pub, logger)["c1"]
        commitments = fetch_commitments(send, recv, founder_pub, logger)
    except (VaultError, ValueError) as exc:
        logger.error("cannot open the vault: %s", exc)
        return False
    i = member_index(name)
    h_i = verification_key(commitments, i, P, Q)
    share = load_share(name)
    if share["index"] != i:
        logger.error("share file is for member %d, not %d", share["index"], i)
        return False

    # 3. d_i = c1^(s_i) with its proof.
    if weak == "no-proof":
        message = {"type": "decryption-share", "d": pow(c1, share["share"], P)}
        logger.warning("WEAK no-proof: sending d%d without a proof", i)
    else:
        message = {"type": "decryption-share", **make_decryption_share(share["share"], i, c1, h_i)}
        logger.info("decryption share: d%d = c1^s%d = %s, proof T1=%s T2=%s z=%s",
                    i, i, short(message["d"]), short(message["T1"]), short(message["T2"]), short(message["z"]))
    if cheat:
        message["d"] = message["d"] * G % P
        logger.warning("CHEATING (A5): sending d%d * g = %s instead of d%d", i, short(message["d"]), i)
    send({k: format(v, "x") if isinstance(v, int) else v for k, v in message.items()})

    reply = recv()
    logger.info("decryption share: server says %s", reply)
    return bool(reply and reply.get("ok"))
