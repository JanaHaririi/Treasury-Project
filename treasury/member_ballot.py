"""Task 3.2 (Person 2): a member casts its encrypted, signed ballot.

Run (server running, founder commitments uploaded, vote N opened by a spending request, task 3.1):
    python -m treasury.member --name M1 --ballot 1 --vote yes
    python -m treasury.member --name M2 --ballot 1 --vote no

Steps:
    1. get the founder-signed commitments from the server and take h = C0,
    2. fresh r: c1 = g^r, c2 = g^v * h^r mod p          (voting.encrypt_vote),
    3. sign ["ballot", GROUP, name, vote number, c1, c2] (ballot_box.make_ballot, P1's format),
    4. send it over the encrypted channel and read the server's ballot-result.
The vote v and the randomness r are never logged or sent; only c1, c2 and the signature are.
"""
from .ballot_box import make_ballot
from .commitments import vault_public_key
from .config import G, P, Q
from .logging_utils import short
from .member_commitments import fetch_commitments
from .voting import encrypt_vote


def cast_ballot(send, recv, own_key, founder_pub, name: str, vote_number: int,
                vote: int, logger) -> bool:
    """Encrypt vote (1 = yes, 0 = no) under h, sign it and send it. True if the server accepted it."""
    if isinstance(vote_number, bool) or not isinstance(vote_number, int) or vote_number < 1:
        logger.error("ballot: bad vote number %r", vote_number)
        return False

    # 1. h = C0 from the founder-signed commitments.
    try:
        commitments = fetch_commitments(send, recv, founder_pub, logger)
    except ValueError as exc:
        logger.error("ballot for vote %d: cannot get the treasury key h: %s", vote_number, exc)
        return False
    h = vault_public_key(commitments)

    # 2. Encrypt the vote with a fresh r.
    try:
        c1, c2 = encrypt_vote(vote, h, P, Q, G)
    except ValueError as exc:
        logger.error("ballot for vote %d: cannot encrypt: %s", vote_number, exc)
        return False

    # 3. Sign ["ballot", GROUP, name, vote number, c1, c2] with this member's ECDSA key.
    message = make_ballot(own_key, name, vote_number, c1, c2)
    logger.info("ballot for vote %d: encrypted under h=%s: c1=%s c2=%s, signed (sig=%s)",
                vote_number, short(h), short(c1), short(c2), message["sig"][:8])

    # 4. Send it over the encrypted channel.
    send(message)
    reply = recv()
    ok = bool(reply and reply.get("ok"))
    if ok:
        logger.info("ballot for vote %d ACCEPTED by the server (%s ballot(s) so far)",
                    vote_number, reply.get("count"))
    else:
        logger.error("ballot for vote %d REJECTED by the server: %s", vote_number, reply)
    return ok
