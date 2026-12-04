# AES-Smash — reduced-round AES-128 key recovery, round × work frontier

Recover the key of reduced-round AES-128 and place a point on a two-dimensional
Pareto frontier: break more rounds, and/or enumerate fewer candidate keys.

## Problem and model
The challenge pins AES-128 targets for rounds 4..10 (standard AES round function;
the final round omits MixColumns; standard key schedule), each under its own fixed,
uniformly random 128-bit key, with public (plaintext, ciphertext) pairs in the
protected target. 10 rounds is full AES-128.

A submission declares `rounds` (the round count it attacks, 4..10), `key_hex` (the
recovered key for that round), and `work_log2` (an integer in [0,128] = log2 of the
candidate keys its attack enumerates), with a ledger `proof.md`.

## Score — two Pareto axes
- **rounds** (higher is better): the AES-128 round count whose key you recovered.
- **work_log2** (lower is better): log2 of the candidate keys enumerated.

The protected `keyrec` checker verifies your key against that round's target and
reports both axes. Full AES-128 brute force is (10, 128). A point (r, w) is on the
frontier when no accepted point has both more rounds and less-or-equal work (or
equal rounds and less work). `bits_lost = 128 - work_log2` is the depth of the
break at that round.

## What does not count
- A key that does not reproduce every public pair of the declared round (keyrec must pass).
- A `work_log2` the ledger does not substantiate by directed inequalities and exact products, with any assumption stated.
- Substituting data, memory, or block-evaluation counts for the key-enumeration count.
- Claiming a round the submitted key does not verify.

## Submission and review
Submit `submission.json` (rounds, key, work claim, the keyrec check) and `proof.md`.
gpt-6-astra reads the claim and ledger against these rules; a person confirms
official results before promotion (promotionMode: manual).
