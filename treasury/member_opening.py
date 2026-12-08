
"""Task 2.3 and Task 2.5: verify a share, then open the vault.
Task 3.4: decrypt a vote's total the same way (decrypt_total)."""

import json

from .commitments import verification_key
from .config import G, GROUP, P, Q
from .founder_shares import load_share
from .keys import private_key_file
from .logging_utils import short
from .member_commitments import fetch_commitments, member_index
from .opening import make_decryption_share
from .requests import sign_request
from .sharing import verify_share
from .vault import VaultError, fetch_vault


def next_seq(name: str) -> int:
    """Get the next signed-request sequence number."""
    path = private_key_file(name).parent / "seq.json"
    last = json.loads(path.read_text())["seq"] if path.exists() else 1
    path.write_text(json.dumps({"seq": last + 1}))
    return last + 1


def send_share_complaint(send, recv, own_key, name: str, i: int, logger) -> None:
    """Send a signed complaint without revealing the secret share."""
    seq = next_seq(name)

    request = sign_request(
        own_key,
        GROUP,
        name,
        seq,
        "share-complaint",
        {
            "index": i,
            "reason": "commitment-verification-failed"
        }
    )

    send({"type": "request", "request": request})
    reply = recv()

    if reply and reply.get("ok"):
        logger.warning(
            "SIGNED SHARE COMPLAINT accepted by server for %s (index %d)",
            name,
            i
        )
    else:
        logger.error("share complaint was rejected by server: %s", reply)


def open_vault(send, recv, own_key, founder_pub, name: str, logger,
               weak=None, cheat=False) -> bool:

    i = member_index(name)

    # 1. Get the founder-signed commitments.
    try:
        commitments = fetch_commitments(send, recv, founder_pub, logger)
    except ValueError as exc:
        logger.error("cannot verify share: %s", exc)
        return False

    # 2. Load ONLY this member's private share.
    try:
        share = load_share(name)
    except (FileNotFoundError, ValueError, KeyError) as exc:
        logger.error("cannot load own share: %s", exc)
        return False

    # 3. Check the share belongs to this member and matches the commitments.
    valid_index = share.get("index") == i

    valid_share = (
        valid_index
        and verify_share(
            share["share"],
            i,
            commitments,
            P,
            Q,
            G
        )
    )

    if not valid_share:
        logger.error(
            "SHARE VERIFICATION FAILED for %s: refusing to participate",
            name
        )

        send_share_complaint(send, recv, own_key, name, i, logger)
        return False

    logger.info(
        "share verification PASSED for %s: g^s%d matches its public commitments",
        name,
        i
    )

    # 4. Signed request to open the vault.
    seq = next_seq(name)

    send({
        "type": "request",
        "request": sign_request(
            own_key,
            GROUP,
            name,
            seq,
            "open-vault",
            {}
        )
    })

    reply = recv()

    if not reply or not reply.get("ok"):
        logger.error("open-vault request (seq %d) rejected: %s", seq, reply)
        return False

    logger.info("open-vault request sent (signed, seq %d): accepted", seq)

    # 5. Get the founder-signed vault.
    try:
        c1 = fetch_vault(send, recv, founder_pub, logger)["c1"]
    except (VaultError, ValueError) as exc:
        logger.error("cannot open the vault: %s", exc)
        return False

    h_i = verification_key(commitments, i, P, Q)

    # 6. Calculate the decryption share and its proof.
    if weak == "no-proof":
        message = {
            "type": "decryption-share",
            "d": pow(c1, share["share"], P)
        }
        logger.warning("WEAK no-proof: sending d%d without a proof", i)
    else:
        message = {
            "type": "decryption-share",
            **make_decryption_share(share["share"], i, c1, h_i)
        }

        logger.info(
            "decryption share: d%d = c1^s%d = %s, proof T1=%s T2=%s z=%s",
            i,
            i,
            short(message["d"]),
            short(message["T1"]),
            short(message["T2"]),
            short(message["z"])
        )

    if cheat:
        message["d"] = message["d"] * G % P
        logger.warning(
            "CHEATING (A5): sending d%d * g = %s instead of d%d",
            i,
            short(message["d"]),
            i
        )

    send({
        k: format(v, "x") if isinstance(v, int) else v
        for k, v in message.items()
    })

    reply = recv()
    logger.info("decryption share: server says %s", reply)

    return bool(reply and reply.get("ok"))


def decrypt_total(send, recv, founder_pub, name: str, vote: int, logger, weak=None) -> bool:
    """Task 3.4: d_i = C1^(s_i) with the same proof as task 2.5, for the product (C1, C2) of a vote's ballots."""
    i = member_index(name)

    send({"type": "get-tally", "vote": vote})
    tally = recv()
    if not tally or not tally.get("ok"):
        logger.error("no tally for vote %d: %s", vote, tally)
        return False
    C1 = int(tally["C1"], 16)
    logger.info("tally of vote %d: %d ballot(s), C1=%s C2=%s",
                vote, tally["count"], short(C1), tally["C2"][:8])

    try:
        commitments = fetch_commitments(send, recv, founder_pub, logger)
    except ValueError as exc:
        logger.error("cannot get the commitments: %s", exc)
        return False
    h_i = verification_key(commitments, i, P, Q)
    share = load_share(name)

    if weak == "no-proof":
        message = {"d": pow(C1, share["share"], P)}
        logger.warning("WEAK no-proof: sending d%d without a proof", i)
    else:
        message = make_decryption_share(share["share"], i, C1, h_i)
        logger.info("decryption share for vote %d: d%d = C1^s%d = %s, proof T1=%s T2=%s z=%s",
                    vote, i, i, short(message["d"]), short(message["T1"]),
                    short(message["T2"]), short(message["z"]))
    send({"type": "tally-share", "vote": vote, **{k: format(v, "x") for k, v in message.items()}})

    reply = recv()
    logger.info("decryption share for vote %d: server says %s", vote, reply)
    return bool(reply and reply.get("ok"))
