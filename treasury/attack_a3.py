"""Bonus attack A3 (Person 3): guessing a short login challenge.

Weakness (--weak short-challenge): the server's interactive-login challenge e is
only 4 bits (task 1.7 normally uses 128). Mallory wants to log in as M3 without
the login secret x_M.

The honest member sends R first, then the server picks e, then the member answers
z = k + e*x_M. Mallory cannot answer that without x_M. Instead she commits R before
she has seen e, betting on a guess e':

    pick a guess e' in {0 .. 15} and a random z, send R = g^z * X_M^(-e') mod p.

If the server's real challenge turns out to be e == e', the check passes with no x_M:

    g^z  ==  R * X_M^e  =  g^z * X_M^(-e') * X_M^e  =  g^z * X_M^(e - e')  =  g^z

so it holds exactly when e == e'. Each attempt therefore wins with probability
1/2^4 = 1/16, about 16 attempts on average. With the real 128-bit challenge the
same bet wins with probability 1/2^128, which never happens in practice.

Mallory uses only M3's PUBLIC login key X_M (= g^x_M); the secret x_M is never used.
"""
import secrets

from .config import G, P, Q
from .login import SHORT_CHALLENGE_BITS


def forge_attempt(X_M: int, guessed_e: int) -> tuple[int, int]:
    """Return (R, z): a random z and R = g^z * X_M^(-guessed_e) mod p.

    This is the honest check rearranged so that it passes with no x_M whenever
    the server's challenge equals guessed_e.
    """
    z = secrets.randbelow(Q)
    R = pow(G, z, P) * pow(X_M, -guessed_e, P) % P
    return R, z


def one_attempt(send, recv, X_M: int, guessed_e: int) -> tuple[bool, int]:
    """One login try as the committed R, guessing the challenge. Returns (accepted, real_e)."""
    R, z = forge_attempt(X_M, guessed_e)
    send({"type": "login", "R": format(R, "x")})
    reply = recv()
    if not reply or "e" not in reply:
        raise RuntimeError(f"no challenge from the server: {reply}")
    real_e = int(reply["e"], 16)                # Mallory already committed R; she only sees e now
    send({"type": "login-z", "z": format(z, "x")})
    result = recv()
    return bool(result and result.get("ok")), real_e


def brute_force(send, recv, X_M: int, max_attempts: int, logger=None) -> tuple[bool, int]:
    """Guess the challenge until the login is accepted or max_attempts is reached.

    All attempts share one channel. Used by the unit tests to check the forge math.
    The live attack uses brute_force_per_connection instead, so that Wireshark shows
    one TCP connection per attempt.

    Returns (succeeded, attempts). Works against any challenge size; it only wins
    quickly when the challenge is small (attack A3).
    """
    for attempt in range(1, max_attempts + 1):
        guessed_e = secrets.randbits(SHORT_CHALLENGE_BITS)   # Mallory bets the server uses 4 bits
        accepted, real_e = one_attempt(send, recv, X_M, guessed_e)
        if accepted:
            if logger:
                logger.warning("A3: logged in as M3 WITHOUT x_M on attempt %d "
                               "(guess e'=%x matched the server's e=%x)", attempt, guessed_e, real_e)
            return True, attempt
    if logger:
        logger.info("A3: no success in %d attempts (challenge too large to guess)", max_attempts)
    return False, max_attempts


def brute_force_per_connection(connect, X_M: int, max_attempts: int, logger=None) -> tuple[bool, int]:
    """Guess the challenge with a FRESH connection for every attempt.

    `connect()` opens a new handshake + encrypted channel, registers the public
    X_M, and returns (send, recv, close). One login attempt is made per connection,
    then it is closed, so the number of TCP connections on the wire matches the
    number of attempts in this log (what capture 4_A3_short_challenge points at).

    Returns (succeeded, attempts).
    """
    for attempt in range(1, max_attempts + 1):
        guessed_e = secrets.randbits(SHORT_CHALLENGE_BITS)   # Mallory bets the server uses 4 bits
        send, recv, close = connect()
        try:
            accepted, real_e = one_attempt(send, recv, X_M, guessed_e)
        finally:
            close()
        if accepted:
            if logger:
                logger.warning("A3: logged in as M3 WITHOUT x_M on attempt %d "
                               "(guess e'=%x matched the server's e=%x)", attempt, guessed_e, real_e)
            return True, attempt
    if logger:
        logger.info("A3: no success in %d attempts (challenge too large to guess)", max_attempts)
    return False, max_attempts