# A5 · Cheating member (task 2.9)

## Setup (once, fresh start)

```bash
python -m treasury.keys --name server        # and M1, M2, M3, M4, M5
python -m treasury.founder certify
python -m treasury.founder_shares
```

## Step 1 · Mallory's goal and the weakness

Mallory is member M3. She wants the vault to stay shut without anyone finding out it was her.
The weakness: with `--weak no-proof` members send `d_i` without a proof, and the server
cannot check that `d_i` really is `c1^(s_i)`. M3 sends `d3 * g` instead of `d3`.

## Step 2 · Run with `--weak no-proof`

```bash
python -m treasury.server --name server --weak no-proof
python -m treasury.founder_upload
python -m treasury.founder_vault
python -m treasury.member --name M1 --open-vault --weak no-proof
python -m treasury.member --name M3 --open-vault --weak no-proof --cheat
python -m treasury.member --name M5 --open-vault --weak no-proof
```

M3's log shows the cheat:

```
M3   WEAK no-proof: sending d3 without a proof
M3   CHEATING (A5): sending d3 * g = cfa0a140 instead of d3
```

## Step 3 · The damage

The server accepts all three shares, so the vault fails to open, and its log cannot say who cheated:

```
server   decryption share from M1: d1=4bb85de0 accepted WITHOUT a proof (WEAK no-proof)
server   decryption share from M3: d3=cfa0a140 accepted WITHOUT a proof (WEAK no-proof)
server   decryption share from M5: d5=74e2ec9b accepted WITHOUT a proof (WEAK no-proof)
server   open vault with S={1, 3, 5}: file key = HKDF(m), AES-GCM decryption FAILED: m is wrong,
         so at least one d_i is wrong, but nothing shows which one
```

`d3 * g` looks like any other number mod p, so nothing points at M3.

## Step 4 · Rerun without `--weak`: the proof stops her

Restart the server without `--weak`, upload again, then:

```bash
python -m treasury.member --name M1 --open-vault
python -m treasury.member --name M3 --open-vault --cheat
python -m treasury.member --name M5 --open-vault
python -m treasury.member --name M2 --open-vault
```

```
server   decryption share from M3: d3=a17662cd T1=cf885216 T2=54f5eaf5 e=f9c56189 z=18b006d5 h3=a85e2d73
         g^z = T1*h3^e and c1^z = T2*d3^e: FAILED, M3 rejected
server   accepted decryption shares: M1, M5 (2 of t=3)
server   accepted decryption shares: M1, M2, M5 (t=3 reached): opening the vault
server   open vault with S={1, 2, 5}: file key = HKDF(m), AES-GCM decryption OK: treasure.txt ...
```

Why it works: the proof shows that the same `s3` is behind `h3 = g^s3` and `d3 = c1^s3`.
`d3` is inside the hash, so sending `d3 * g` with the old proof changes `e` and the check fails.
Making a new proof for `d3 * g` is no way out either: it would need one number that is both
`log_g(h3)` and `log_c1(d3 * g)`, and no such number exists. So the server names M3 and uses M2 instead.
