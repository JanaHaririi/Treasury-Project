# A3 · Short login challenge (bonus attack)

Mallory logs in as M3 **without** M3's login secret x_M, because the server's
interactive-login challenge is only 4 bits.

## Setup (once)

```bash
python -m treasury.keys --name server        # and M1, M2, M3, M4, M5
python -m treasury.founder certify
```

## Step 1 · Mallory's goal and the weakness

Goal: pass the interactive login (task 1.7) as M3 without knowing x_M.
Weakness (`--weak short-challenge`): the challenge e is 4 bits, so there are only
16 possible values. The member sends R first, then the server picks e, then the
member answers z. Mallory commits R before she sees e by betting on a guess e':

```
guess e' in {0..15}, pick random z, send R = g^z * X_M^(-e')
```

When the server's real e equals e', the honest check passes with no x_M:

```
g^z == R * X_M^e = g^z * X_M^(-e') * X_M^e = g^z * X_M^(e-e')   ( = g^z iff e == e' )
```

Mallory uses only M3's public login key X_M; she never uses the secret x_M. She reads
X_M from the public file `runtime/data/public/M3.login.json`, written when M3 registers;
she never reads `runtime/data/M3/login_secret.json`, which holds x_M.

Threat model: Mallory does have M3's transport key (`runtime/data/M3/private_key.pem`)
and certificate. The signed handshake needs that key, so without it she could not even
reach M3's login. The login secret x_M is separate from the ECDSA key, so the login is a
second check on top of it: A3 shows that a 4-bit challenge lets someone with a stolen
transport key, but without x_M, log in as M3.

## Step 2 · Run with `--weak short-challenge`

M3 registers once first, which publishes its public X_M. Then Mallory attacks, opening
one fresh connection per attempt:

```bash
python -m treasury.server --name server --weak short-challenge
python -m treasury.member --name M3          # M3 logs in once; publishes public X_M
python -m treasury.mallory --attack A3 --weak short-challenge --runs 5
```

The attempt count in Mallory's log equals the number of TCP connections, which is what
capture `4_A3_short_challenge` points at.

## Step 3 · The damage

Mallory's log shows her logging in as M3 without x_M, and the server's log shows a
tiny challenge and an accepted login:

```
mallory  A3: attacking M3's interactive login; using only the public X_M=b04d94e5 (never x_M)
mallory  A3: logged in as M3 WITHOUT x_M on attempt 4 (guess e'=0 matched the server's e=0)
mallory  A3 summary over 5 run(s): attempts = [36, 39, 4, 29, 13], average = 24.2 (expected ~16 for a 4-bit challenge)

server   login M3: WEAK short-challenge, e has only 4 bits: e=9
server   login M3: R=ad58d545 e=9 z=38e1bb34 g^z = R*X^e: OK
```

Across runs the number of attempts averages about 16, which is 2^4: one in every
sixteen guesses hits the server's challenge.

## Step 4 · Rerun without `--weak`: the real challenge stops her

```bash
python -m treasury.server --name server
python -m treasury.member --name M3
python -m treasury.mallory --attack A3 --weak short-challenge --runs 1
```

```
mallory  A3: no success in 300 attempts (challenge too large to guess)
```

Why it works: with a 128-bit challenge, guessing e' = e has probability 1/2^128.
The bet effectively never pays off, so a committed R is useless without x_M.