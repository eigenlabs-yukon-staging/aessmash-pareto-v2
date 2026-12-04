# 4-round AES-128 key recovery by the integral (Square) attack on a chosen delta-set

## Claim
The key `2a2e0390fa9dd7e7ddb8e8aa432052d2` reproduces all 256 public pairs of the protected
4-round AES-128 target (keyrec passes, rounds=4). The public plaintexts form a chosen delta-set
saturated in state byte 0. The integral attack enumerates exactly 41472 < 2^16 candidate keys to
recover this key, so the Pareto point is (rounds=4, work_log2=16), bits_lost=112.

## Reproducible evidence (experiment `integral`, source `attack.py`)
`attack.py` runs the attack BLIND on the public delta-set (it is not given the key) and prints a
JSON witness. It:
1. reconstructs the delta-set plaintexts and ASSERTS the structure: byte 0 takes all 256 values,
   the other 15 bytes are constant (so the set is saturated in one byte);
2. for each of the 16 last-round-key byte positions j, computes the survivor set
   S_j = { g : XOR over the 256 ciphertexts of INV_SBOX[ct[j] ^ g] == 0 }. By the integral
   balance-after-three-rounds property of AES, the correct last-round-key byte lies in S_j;
3. reports the 16 sizes |S_j| = (2,2,2,1,3,1,3,1,1,2,3,4,2,3,2,2); the number of full candidate
   keys the attack constructs and tests is exactly their product, 41472;
4. enumerates that product, inverts each last-round key through the AES-128 key schedule to a
   master key, tests it, and recovers `2a2e0390fa9dd7e7ddb8e8aa432052d2`, then re-verifies it
   reproduces all 256 pairs.

## Enumeration count (exact, directed)
candidate keys enumerated = PRODUCT_{j=0..15} |S_j| = 41472 (exact product, computed from the
public ciphertexts by `attack.py`). Directed bound: 41472 < 65536 = 2^16. The declared integer
work_log2 = 16 satisfies 2^16 >= 41472, an honest upper bound (not an undercount). bits_lost = 112.

## Modeling assumption
The balance-after-three-rounds property is an exact combinatorial identity of AES over a byte-
saturated delta-set (Daemen-Rijmen, the Square attack), not a probabilistic distinguisher. The only
data-dependent quantities are the 16 survivor sizes, which `attack.py` computes from the public
ciphertexts; their product is the exact enumeration count. keyrec independently confirms the key.
