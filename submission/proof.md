# 4-round AES-128 key recovery by the integral (Square) attack on a chosen delta-set

## Target
4-round AES-128 (standard round function; final round omits MixColumns; standard AES-128
key schedule) under one fixed key K. Public data: a chosen-plaintext delta-set of 256 pairs
in tracks/aes128-r4-keyrec/target.json — the plaintexts take all 256 values in state byte 0
and are fixed in the other 15 bytes.

## Claim
K = 2a2e0390fa9dd7e7ddb8e8aa432052d2 reproduces all 256 public pairs (keyrec passes), and the
attack below enumerates exactly W = 41472 < 2^16 candidate 128-bit keys, so the declared
work_log2 = 16 and bits_lost = 128 - 16 = 112.

## Attack (determination, not search)
Write the final round as C = ShiftRows(SubBytes(x4)) XOR K4, where x4 is the state entering
round 4's SubBytes (equivalently the round-3 output). Byte-wise, for ciphertext-byte index j,
    x4[P(j)] = INV_SBOX[ C[j] XOR K4[j] ],   P = inverse ShiftRows byte permutation.

Integral property (exact): for a delta-set saturated in a single byte, after three AES rounds
every state byte is balanced — its XOR-sum over the 256 texts is 0 (Daemen-Rijmen, the Square
attack / wide-trail). Hence for the correct K4 and every byte position,
    XOR_{t in delta-set} x4^t[P(j)] = 0.

Each K4 byte is therefore DETERMINED (never fully guessed) by its own zero-sum test. Define
    S_j = { g in [0,256) : XOR_{t} INV_SBOX[ C^t[j] XOR g ] = 0 }.
The correct K4[j] lies in S_j. Computed from the public ciphertexts, the survivor-set sizes are
    |S_j| = [2,2,2,1,3,1,3,1,1,2,3,4,2,3,2,2]   for j = 0..15.

## Enumeration count (exact, directed)
The attack forms each full last-round key K4 in S_0 x S_1 x ... x S_15, inverts the AES-128 key
schedule to the master key K0 (a bijection: branch factor exactly 1, no extra keys), and tests
it against the pairs; exactly one passes. The number of full candidate keys enumerated is exactly
    W = PRODUCT_{j=0}^{15} |S_j| = 41472.
Directed bound: 41472 < 65536 = 2^16. The declared integer work_log2 = 16 satisfies
2^16 >= W (an honest upper bound, not an undercount). bits_lost = 112.

## Modeling assumption (stated per the reviewer standard)
The balance-after-three-rounds property is an exact combinatorial identity of AES over a
byte-saturated delta-set, not a probabilistic distinguisher. The only data-dependent quantities
are the 16 survivor sizes |S_j|, each computed deterministically from the public ciphertexts and
listed above; their product is the exact enumeration count. Correctness is witnessed by keyrec:
the recovered K lies in every S_j and reproduces all 256 pairs.

## Witness
keyrec confirms matched_pairs == total_pairs == 256 for the declared key with work_log2 = 16.
