# Treasury Project

A shared treasury for a group of members, protected with three milestones of cryptography:

1. **Secure channel and login:** founder-signed certificates, a signed ECDH handshake, an AES-256-GCM channel, proof-of-knowledge logins and signed requests.
2. **The treasury key:** Shamir sharing of the treasury key, signed commitments, an encrypted vault, and opening it with decryption shares checked by equality-of-discrete-log proofs.
3. **Private spending vote:** encrypted yes/no ballots, multiplied together on the server, with only the total ever decrypted.

GROUP: `10005950-13001484-13003584-13004912` (set in `treasury/config.py`)

## Team

| Name | Student ID |
|---|---|
| Jana Mohamed | 10005950 |
| Aisha Abdelhamid | 13004912 |
| Youssef Mohamed | 13001484 |
| Omar Mohammed | 13003584 |

---

## Contents

1. [Install](#install)
2. [Programs and ports](#programs-and-ports)
3. [Setup: keys and certificates (task 1.1)](#setup-keys-and-certificates-task-11)
4. [Milestone 1: secure channel and login](#milestone-1-secure-channel-and-login)
5. [Milestone 2: the treasury key](#milestone-2-the-treasury-key)
6. [Milestone 3: private spending vote](#milestone-3-private-spending-vote)
7. [Bonus attack (F1)](#bonus-attack-f1)
8. [Wireshark captures (F2)](#wireshark-captures-f2)
9. [Tests](#tests)
10. [Weak modes](#weak-modes)
11. [Project layout](#project-layout)
12. [Important rules](#important-rules)

---

## Install

Python 3.10 or newer, and Wireshark for the captures.

```bash
python -m venv .venv
python -m pip install -r requirements.txt
```

Activate the virtual environment in **every** terminal before running anything:

```powershell
# Windows PowerShell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.venv\Scripts\Activate.ps1
```

```bash
# macOS / Linux
source .venv/bin/activate
```

All commands below are run from the project folder (the one that holds `treasury/`).

---

## Programs and ports

| Program | Command | Listens on |
|---|---|---|
| Server | `python -m treasury.server --name server` | `127.0.0.1:5050` |
| Member | `python -m treasury.member --name M1` (M1 ... M5) | connects to 5050, or 6000 through Mallory |
| Founder | `python -m treasury.founder ...`, `treasury.founder_shares`, `treasury.founder_upload`, `treasury.founder_vault` | - |
| Mallory | `python -m treasury.mallory --attack ...` | `127.0.0.1:6000` |

Options every program takes: `--host`, `--port`, `--t` (default 3), `--n` (default 5) and `--weak <name>` (see [Weak modes](#weak-modes)).

- The server runs in its own terminal and stays open. Stop it with Ctrl+C.
- The server keeps registrations, sequence numbers, votes and ballots **in memory only**. Restarting it clears them. Commitments and the vault are kept on disk in `runtime/data/server/`.
- Every program logs to its terminal and to `runtime/logs/<program>.log`. Log files are appended to, not replaced.

---

## Setup: keys and certificates (task 1.1)

Run once, on a fresh start. Each program makes its own key pair, then the founder certifies them.

```bash
python -m treasury.keys --name server
python -m treasury.keys --name M1
python -m treasury.keys --name M2
python -m treasury.keys --name M3
python -m treasury.keys --name M4
python -m treasury.keys --name M5
python -m treasury.founder certify
```

- Each private key stays in `runtime/data/<name>/private_key.pem`. Only the public key goes to `runtime/data/public/`.
- `founder certify` creates the founder's key pair (if it does not exist yet), writes `founder.pub`, and issues a certificate for the server and M1 ... M5.

---

## Milestone 1: secure channel and login

### Handshake, encrypted channel, login and a signed request (tasks 1.3 - 1.9)

Terminal 1:

```bash
python -m treasury.server --name server
```

Terminal 2:

```bash
python -m treasury.member --name M1
```

In one run, M1:

1. checks the server's certificate and does the signed ECDH handshake (1.3),
2. switches to the AES-256-GCM channel with directional HKDF keys and nonce counters (1.4),
3. registers its login secret, `X_M = g^x_M` (1.6),
4. logs in interactively (1.7) and non-interactively (1.8),
5. sends a signed spending request `{"amount": 50, "reason": "pizza"}` with sequence number 1 (1.9).

Choose the login:

```bash
python -m treasury.member --name M2 --login interactive
python -m treasury.member --name M2 --login noninteractive
python -m treasury.member --name M2 --login both        # default
```

The login secret `x_M` is kept in `runtime/data/<name>/login_secret.json`. The server keeps the first `X_M` of each member while it runs.

### Bad-certificate demo (task 1.2)

Make the bad certificates once:

```bash
python -m treasury.founder bad-certs
```

Then, with a normal server running, show the handshake refusing each one:

| Bad certificate | Command | Who refuses |
|---|---|---|
| Signed by a key other than the founder's | `python -m treasury.member --name M1 --cert M1.bad-signer` | the server |
| From another group | `python -m treasury.member --name M1 --cert M1.bad-group` | the server |
| Wrong name | restart the server with `python -m treasury.server --name server --cert M2`, then `python -m treasury.member --name M1` | M1 (expected `server`, got `M2`) |

Each refusal is logged with the check that failed and its values.

### No-encryption mode (task 1.5)

The handshake runs, then frames are sent in clear. Used only for capture `1_plain`.

```bash
python -m treasury.server --name server --weak no-encryption
python -m treasury.member --name M1 --weak no-encryption
```

### Frame replay (task 1.11)

Mallory sits on port 6000 and forwards every frame, except that she resends (or changes) one encrypted frame from M1. Each in its own terminal:

```bash
python -m treasury.server --name server
python -m treasury.mallory --attack replay-frame       # or: --attack change-frame
python -m treasury.member --name M1 --port 6000
```

- `replay-frame`: the server sees the same nonce counter twice and closes the connection.
- `change-frame`: one bit of the ciphertext is flipped, AES-GCM decryption fails, and the server closes the connection.
- `--frame N` picks which encrypted frame to attack (default 0).

### A1: unsigned handshake (task 1.10, mandatory)

**Step 1 · Goal and weakness.** Mallory wants to read and change M1's traffic. With `--weak unsigned-handshake` nobody signs the handshake, so she can make her own handshake with each side.

**Step 2 · Run with `--weak`.** Each in its own terminal:

```bash
python -m treasury.server --name server --weak unsigned-handshake
python -m treasury.mallory --attack A1 --weak unsigned-handshake
python -m treasury.member --name M1 --port 6000 --weak unsigned-handshake
```

`runtime/logs/mallory.log` shows everything in clear, including M1's login.

**Step 3 · The damage, and its limit.** Mallory reads the whole session. She also changes M1's signed request (`amount` + 1) but keeps the old signature, so the server rejects it: she still cannot forge a signed request.

**Step 4 · Rerun without `--weak`.** Leave Mallory running and start M1 normally:

```bash
python -m treasury.member --name M1 --port 6000
```

M1 rejects the handshake because the server's signature is missing.

---

## Milestone 2: the treasury key

### Founder setup (tasks 2.1, 2.2, 2.4)

After [Setup](#setup-keys-and-certificates-task-11). The server must be running for the last two commands.

```bash
python -m treasury.founder_shares       # 2.1 shares + 2.2 signed commitments
python -m treasury.founder_upload       # 2.2 commitments to the server
python -m treasury.founder_vault        # 2.4 lock treasure.txt in the vault
```

- `founder_shares` writes `s_i` to `runtime/data/M<i>/share.json` (only `M<i>` reads it) and the founder-signed commitments to `runtime/data/public/commitments.json`. `s` and the `a_j` are never written to a file and are erased.
- `founder_vault` encrypts a file, uploads `c1`, `c2` and the encrypted file, then erases `u`, `r` and `m`. To lock another file: `python -m treasury.founder_vault --file other.pdf` (up to 1 MiB).
- To see the commitments, `h` and your own `h_i` from a member: `python -m treasury.member_commitments --name M1`.

### Share check and complaint (task 2.3)

Every member checks `g^(s_i) = h_i` before taking part. If the check fails, it sends a signed complaint and refuses.

To show it: back up `runtime/data/M2/share.json`, change the last hex digit of its `"share"` value, run `python -m treasury.member --name M2 --open-vault`, then put the backup back. M2 logs `SHARE VERIFICATION FAILED` and the server logs `SIGNED SHARE COMPLAINT`.

### Opening the vault (tasks 2.5 - 2.7)

Each member that agrees sends a signed open-vault request and its decryption share with a proof. The vault opens when `t` shares are accepted:

```bash
python -m treasury.member --name M1 --open-vault
python -m treasury.member --name M3 --open-vault
python -m treasury.member --name M5 --open-vault
```

The opened file is written to `runtime/data/server/opened/`. Any `t` members work, for example M2, M4, M5.

### A5: cheating member (task 2.9, mandatory)

The full four-step demo, with the expected log lines, is in [`docs/A5_DEMO.md`](docs/A5_DEMO.md). In short:

```bash
# Step 2: weak run (server restarted with --weak no-proof, then founder_upload and founder_vault)
python -m treasury.server --name server --weak no-proof
python -m treasury.member --name M1 --open-vault --weak no-proof
python -m treasury.member --name M3 --open-vault --weak no-proof --cheat
python -m treasury.member --name M5 --open-vault --weak no-proof

# Step 4: secure run (server restarted without --weak, then founder_upload and founder_vault)
python -m treasury.member --name M1 --open-vault
python -m treasury.member --name M3 --open-vault --cheat
python -m treasury.member --name M5 --open-vault
python -m treasury.member --name M2 --open-vault
```

Weak: the vault does not open and nobody can tell who cheated. Secure: M3's proof fails, the server rejects M3 and opens the vault with M2.

### Other t and n (task 2.8)

For example 2-of-4 (rerun the 3-of-5 setup afterwards):

```bash
python -m treasury.founder_shares --t 2 --n 4
python -m treasury.server --name server --t 2 --n 4
python -m treasury.founder_upload
python -m treasury.founder_vault
python -m treasury.member --name M1 --open-vault
python -m treasury.member --name M4 --open-vault
```

---

## Milestone 3: private spending vote

Needs the [founder setup](#founder-setup-tasks-21-22-24) (the commitments give the treasury key `h`).

### 1. Open a vote (task 3.1)

On a freshly started server, a member sends a signed spending request:

```bash
python -m treasury.member --name M1
```

The reply and the server log show the vote number, e.g. `'vote': 1`.

### 2. Cast the ballots (task 3.2)

```bash
python -m treasury.member --name M1 --ballot 1 --vote yes
python -m treasury.member --name M2 --ballot 1 --vote no
python -m treasury.member --name M3 --ballot 1 --vote yes
python -m treasury.member --name M4 --ballot 1 --vote yes
python -m treasury.member --name M5 --ballot 1 --vote no
```

Each member takes `h = C0` from the founder-signed commitments, picks a fresh `r`, computes `c1 = g^r` and `c2 = g^v * h^r mod p`, signs `["ballot", GROUP, name, N, c1, c2]` with its ECDSA key and sends it over the encrypted channel. The vote and `r` are never logged or sent.

The server (task 3.3) checks each signature, accepts one ballot per member per vote, and multiplies all `c1` into `C1` and all `c2` into `C2`. A second ballot from the same member is refused.

### 3. Decrypt the total (task 3.4)

Any `t` members send their decryption share of `C1`, with the same proof as for the vault:

```bash
python -m treasury.member --name M1 --decrypt-vote 1
python -m treasury.member --name M3 --decrypt-vote 1
python -m treasury.member --name M5 --decrypt-vote 1
```

The server checks each proof, combines the `t` shares into `g^T`, finds `T` by trying 0, 1, ..., number of ballots, and logs whether the request passed (`T >= 3`). With the ballots above: `T = 3`, PASSED.

### Full vote and log check (task 3.5)

Run steps 1 to 3 above in one server run. `runtime/logs/server.log` shows only ciphertexts, `C1`, `C2` and the final total, never a single vote.

---

## Bonus attack (F1)

The bonus is **A3, short login challenge**. Under `--weak short-challenge` the server's
interactive-login challenge (task 1.7) is only 4 bits, so Mallory logs in as M3 without the
login secret `x_M` by guessing it.

M3 registers once as a normal member first. That publishes its **public** login key
`X_M` to `runtime/data/public/M3.login.json`. Mallory reads `X_M` from there and never
touches `x_M` (`runtime/data/M3/login_secret.json`). She does have M3's transport key
(`runtime/data/M3/private_key.pem`), because the signed handshake needs it to reach M3's
login at all; A3 attacks the login, not the channel:

```bash
python -m treasury.server --name server --weak short-challenge
python -m treasury.member --name M3          # M3 logs in once; publishes public X_M
python -m treasury.mallory --attack A3 --weak short-challenge --runs 5
```

She commits `R = g^z * X_M^(-e')` for a guess `e'` and a random `z`; when the server's `e`
equals `e'` the check `g^z = R * X_M^e` passes with no `x_M`. One guess in sixteen hits, so
she succeeds in about 16 attempts on average. Mallory opens **one fresh connection per
attempt**, so the number of TCP connections matches the attempt count in her log (what
capture `4_A3_short_challenge` points at). Without `--weak` the challenge is 128 bits and
she never gets in:

```bash
python -m treasury.server --name server
python -m treasury.member --name M3
python -m treasury.mallory --attack A3 --weak short-challenge --runs 1
```

Full four-step demo with logs: `docs/A3_DEMO.md`.

---

## Wireshark captures (F2)

- Interface: **loopback** (on Windows: *Adapter for loopback traffic capture*, from Npcap).
- Capture filter: `tcp.port == 5050 || tcp.port == 6000`
- Save each capture as `.pcapng` in its own folder under `captures/`, together with the logs of every program from the same run.

Before each capture, clear the old logs, and after it, copy them next to the capture:

```powershell
Remove-Item runtime\logs\*.log
# ... start Wireshark, run the commands, stop Wireshark, save captures\<name>\<name>.pcapng
Copy-Item runtime\logs\*.log captures\<name>\
```

| Capture | Commands (each in its own terminal) | What it shows |
|---|---|---|
| `1_plain` | `python -m treasury.server --name server --weak no-encryption`<br>`python -m treasury.member --name M1 --weak no-encryption` | the login and request readable in clear |
| `2_secure` | `python -m treasury.server --name server`<br>`python -m treasury.member --name M1` | after the handshake, only encrypted frames |
| `3_A1_mitm` | `python -m treasury.server --name server --weak unsigned-handshake`<br>`python -m treasury.mallory --attack A1 --weak unsigned-handshake`<br>`python -m treasury.member --name M1 --port 6000 --weak unsigned-handshake` | two separate handshakes through Mallory on port 6000 |
| `6_replayed_frame` | `python -m treasury.server --name server`<br>`python -m treasury.mallory --attack replay-frame`<br>`python -m treasury.member --name M1 --port 6000` | the same frame sent twice, then the server closing |
| `4_A3_short_challenge` | `python -m treasury.server --name server --weak short-challenge`<br>`python -m treasury.member --name M3`<br>`python -m treasury.mallory --attack A3 --weak short-challenge --runs 5` | one TCP connection per login attempt; their number matches Mallory's log |

`.gitignore` excludes `*.pcapng` and `*.log`, so the captures are not committed: add the `captures/` folder to the submission yourself.

---

## Tests

```bash
python -m unittest discover -s tests -v
```

One file only, for example:

```bash
python -m unittest tests.test_member_ballots -v
```

---

## Weak modes

With no `--weak` option every program runs the secure version.

| Attack | `--weak` name | Programs | Status |
|---|---|---|---|
| A1 unsigned handshake (mandatory) | `unsigned-handshake` | server, Mallory, member | done |
| A2 reused signing nonce | `fixed-nonce` | - | not done (optional) |
| A3 short login challenge | `short-challenge` | server, Mallory, member | bonus, done |
| A4 replayed non-interactive login | `no-nonce` | - | not done (optional) |
| A5 missing decryption proof (mandatory) | `no-proof` | server, member (`--cheat` for M3) | done |
| A6 missing share check | `no-share-check` | - | not done (optional) |
| A7 unsigned ballots | `unsigned-ballots` | server only | server side only (optional) |
| Capture `1_plain` only | `no-encryption` | server, member | done |

---

## Project layout

```text
treasury/
  config.py               GROUP, p, q, g, t and n, ports
  encoding.py             canonical JSON and the project hash H
  logging_utils.py        one-line logs to the terminal and runtime/logs/
  framing.py              4-byte big-endian length-prefixed frames
  network.py              starter TCP helpers
  cli.py                  options shared by every program

  keys.py                 P-256 key pairs, key files, ECDSA signatures (1.1)
  certificates.py         certificate format and the four checks (1.2)
  founder.py              founder key, certificates, bad-certificate demo (1.1, 1.2)
  handshake.py            signed ECDH handshake (1.3)
  channel.py              HKDF session keys, AES-256-GCM channel, no-encryption mode (1.4, 1.5)
  login.py                registration, interactive and non-interactive login (1.6 - 1.8)
  requests.py             signed requests and sequence numbers (1.9)
  frame_replay.py         Mallory's frame replay and frame change (1.11)
  mallory.py              attack harness: A1 proxy, frame attacks (1.10, 1.11)

  sharing.py              Shamir sharing and the share check (2.1, 2.3)
  commitments.py          commitments, h and h_i (2.2)
  signed_commitments.py   founder-signed commitments format (2.2)
  founder_shares.py       founder: shares and signed commitments (2.1, 2.2)
  founder_upload.py       founder: uploads the commitments (2.2)
  commitments_server.py   server: keeps and hands out the commitments (2.2)
  member_commitments.py   member: fetches and checks the commitments (2.2)
  vault.py                vault maths and file encryption (2.4)
  founder_vault.py        founder: creates and uploads the vault (2.4)
  vault_server.py         server: keeps the vault and opens it (2.4, 2.7)
  opening.py              decryption shares, proofs and combining (2.5 - 2.7)
  opening_server.py       server: checks the proofs (2.6)
  member_opening.py       member: share check and complaint, vault opening, vote total share (2.3, 2.5, 3.4)

  vote_manager.py         vote numbers and the pass rule (3.1)
  voting.py               ballot encryption and the signed ballot transcript (3.2)
  member_ballot.py        member: encrypts, signs and sends its ballot (3.2)
  ballot_box.py           server: checks and multiplies the ballots (3.3)
  tally_server.py         server: decrypts the vote total (3.4)

  server.py               the server program
  member.py               the member program
tests/                    unit and over-the-channel tests for every task
docs/A5_DEMO.md           four-step A5 demo with expected logs
treasure.txt              the default file locked in the vault
```

Files created at run time:

```text
runtime/
  data/
    <name>/private_key.pem        each program's own private key
    M<i>/login_secret.json        member's login secret x_M
    M<i>/share.json               member's Shamir share s_i
    M<i>/seq.json                 member's last signed-request sequence number
    public/*.pub, *.cert.json     public keys and certificates
    public/commitments.json       founder-signed commitments
    server/commitments.json       the server's copy of the commitments
    server/vault.json             the founder-signed vault
    server/opened/                files from opened vaults
  logs/<program>.log
```

---

## Important rules

- Use `secrets`, never `random`, for cryptographic randomness.
- Never log private keys, login secrets, Shamir shares, plaintext vault keys or votes.
- Each program keeps its private values in its own data folder and never reads another program's private files.
- Use `--weak <name>` only to demonstrate the matching attack. With no `--weak`, the secure version runs.