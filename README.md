# Treasury Project

ICS505 Cryptography group project. GROUP = `10005950-13001484-13003584-13004912`.

A treasury of five members (M1-M5) keeps a vault that any 3 of them can open together but no 2 can,
over a signed and encrypted channel, with private spending votes. The founder sets everything up once,
the server checks everything, and Mallory runs the attacks.

| Student ID | Name | Role |
| --- | --- | --- |
| 10005950 | Jana Haririi | Person 2 and team lead |
| 13001484 | Youssef Mohamed | Person 3 |
| 13003584 | Omar Mohammed | Person 4 |
| 13004912 | Aisha Abdelhamid | Person 1 |

## 1. Install

Python 3.10 or later.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install pytest        # needed by tests/test_vote_manager.py
```

Every command below runs from the project folder with the virtual environment active.
Programs that run at the same time (the server, Mallory, members) each need their own terminal.
Stop the server or Mallory with Ctrl+C.

## 2. Run the tests

```bash
python -m unittest discover -s tests -v
```

## 3. Setup (once)

Each program makes its own key pair, then the founder certifies them all:

```bash
python -m treasury.keys --name server
python -m treasury.keys --name M1
python -m treasury.keys --name M2
python -m treasury.keys --name M3
python -m treasury.keys --name M4
python -m treasury.keys --name M5
python -m treasury.founder certify
```

Private keys stay in `runtime/data/<name>/`; public keys, `founder.pub` and the certificates
go to `runtime/data/public/`. Logs are written to `runtime/logs/<name>.log`.

## 4. Milestone 1: secure channel and login

Terminal 1, the server:

```bash
python -m treasury.server --name server
```

Terminal 2, a member. Each run does the signed handshake, opens the AES-256-GCM channel,
registers, logs in and sends one signed request:

```bash
python -m treasury.member --name M1                            # registers, logs in both ways, signed request
python -m treasury.member --name M2 --login interactive
python -m treasury.member --name M2 --login noninteractive
```

The default run sends its signed request with `seq = 1`, so run it once per member per server run.

### Bad-certificate demos (task 1.2)

```bash
python -m treasury.founder bad-certs                             # makes M1.bad-signer and M1.bad-group
```

With the server running normally:

```bash
python -m treasury.member --name M1 --cert M1.bad-signer         # server log: founder signature FAILED, REJECTED
python -m treasury.member --name M1 --cert M1.bad-group          # server log: group FAILED, REJECTED
```

Wrong name: restart the server with M2's certificate, then connect M1:

```bash
python -m treasury.server --name server --cert M2
python -m treasury.member --name M1                              # M1 log: name FAILED (got M2, expected server)
```

### Replayed and changed frames (task 1.11)

Server running normally, then Mallory between M1 and the server on port 6000:

```bash
python -m treasury.mallory --attack replay-frame --frame 0
python -m treasury.member --name M1 --port 6000                  # the server closes the connection: replayed frame
```

```bash
python -m treasury.mallory --attack change-frame --frame 0
python -m treasury.member --name M1 --port 6000                  # the server closes the connection: decryption FAILED
```

## 5. Milestone 2: the treasury key

Founder setup first (shares and signed commitments), then start the server, then upload:

```bash
python -m treasury.founder_shares                                # s_i to runtime/data/Mi/share.json, signed commitments
python -m treasury.server --name server                          # separate terminal
python -m treasury.founder_upload                                # the server checks and stores the commitments
python -m treasury.founder_vault                                 # the signed vault
```

A member can fetch the commitments and see h and its own h_i:

```bash
python -m treasury.member_commitments --name M3
```

Open the vault with any 3 members. Each sends a signed open-vault request and its decryption share
with a proof:

```bash
python -m treasury.member --name M1 --open-vault
python -m treasury.member --name M3 --open-vault
python -m treasury.member --name M5 --open-vault
```

The opened file is written to `runtime/data/server/opened/`.

## 6. Milestone 3: private spending vote

With the Milestone 2 setup done and the server running (and the commitments uploaded):

```bash
# 1. A signed spending request opens vote 1 (the reply shows 'vote': 1)
python -m treasury.member --name M1

# 2. Five encrypted, signed ballots
python -m treasury.member --name M1 --ballot 1 --vote yes
python -m treasury.member --name M2 --ballot 1 --vote yes
python -m treasury.member --name M3 --ballot 1 --vote yes
python -m treasury.member --name M4 --ballot 1 --vote no
python -m treasury.member --name M5 --ballot 1 --vote no

# 3. One ballot per member per vote: this one is REJECTED (already voted in this vote)
python -m treasury.member --name M1 --ballot 1 --vote yes

# 4. Any 3 members decrypt the total
python -m treasury.member --name M1 --decrypt-vote 1
python -m treasury.member --name M2 --decrypt-vote 1
python -m treasury.member --name M3 --decrypt-vote 1
```

The third share gives `total: 3, passed: True` (a request passes if T >= 3).

Log check (task 3.5), in PowerShell:

```powershell
Select-String -Path runtime\logs\server.log -Pattern "ACCEPTED|REJECTED|PASSED"
Select-String -Path runtime\logs\server.log -Pattern "\byes\b|\bno\b"
```

The first shows each ballot as `c1=... c2=...` only. The second finds a single line, the final total:
no single vote appears anywhere in the server's log.

## 7. Attacks

Each attack runs only with its `--weak` option. Without it, the secure version runs and the attack fails.

### A1 · Unsigned handshake (mandatory)

Mallory sits between M1 and the server on port 6000 and runs her own handshake with each side.

```bash
python -m treasury.server --name server --weak unsigned-handshake
python -m treasury.mallory --attack A1 --weak unsigned-handshake
python -m treasury.member --name M1 --port 6000 --weak unsigned-handshake
```

Mallory's log shows every message of M1 and the server in clear (`M1 -> Mallory (readable)`),
and her attempt to change M1's signed request.

The fix: restart the server and M1 without `--weak` (Mallory unchanged). The handshake is signed now,
Mallory has no private key for the server or M1, and M1 refuses the connection:

```bash
python -m treasury.server --name server
python -m treasury.member --name M1 --port 6000                  # M1 log: handshake FAILED, connection closed
```

### A5 · Missing decryption proof (mandatory)

M3 cheats by sending `d3 * g` instead of `d3` when the vault is opened. The full four-step demo,
with the expected log lines, is in [docs/A5_DEMO.md](docs/A5_DEMO.md). In short:

```bash
# With the weakness: the vault fails to open and nothing shows who cheated
python -m treasury.server --name server --weak no-proof
python -m treasury.founder_upload
python -m treasury.founder_vault
python -m treasury.member --name M1 --open-vault --weak no-proof
python -m treasury.member --name M3 --open-vault --weak no-proof --cheat
python -m treasury.member --name M5 --open-vault --weak no-proof

# Without it: M3's proof fails, the server rejects M3 and opens the vault with M2 instead
python -m treasury.server --name server
python -m treasury.founder_upload
python -m treasury.founder_vault
python -m treasury.member --name M1 --open-vault
python -m treasury.member --name M3 --open-vault --cheat
python -m treasury.member --name M5 --open-vault
python -m treasury.member --name M2 --open-vault
```

### Bonus attack

To be added when it is done: which attack (A2, A3, A4, A6 or A7), its commands, and the rerun without `--weak`.

| Attack | `--weak` name | Status |
| --- | --- | --- |
| A1 unsigned handshake | `unsigned-handshake` | Mandatory |
| A2 reused signing nonce | `fixed-nonce` | Optional bonus |
| A3 short login challenge | `short-challenge` | Optional bonus |
| A4 replayed non-interactive login | `no-nonce` | Optional bonus |
| A5 missing decryption proof | `no-proof` | Mandatory |
| A6 missing share check | `no-share-check` | Optional bonus |
| A7 unsigned ballots | `unsigned-ballots` | Optional bonus |

## 8. Wireshark captures

To be added when the captures are made: each capture's name, the commands to run while capturing,
and what it shows. Capture on the loopback interface (on Windows: Npcap Loopback Adapter),
filter `tcp.port == 5050` (and `tcp.port == 6000` for Mallory). The plain capture uses
`--weak no-encryption` on both the server and the member.

## 9. Rules the code follows

- Cryptographic randomness comes from `secrets`, never `random`.
- No private key, login secret, Shamir share or plaintext vault key is ever logged.
- Each program keeps its private values in its own folder under `runtime/data/` and never reads another's.
- The server listens on 127.0.0.1:5050; Mallory's proxy on port 6000.