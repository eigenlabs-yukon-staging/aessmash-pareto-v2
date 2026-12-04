# 4-round AES-128 key recovery by the integral attack on a chosen delta-set

## Claim
`K = 2a2e0390fa9dd7e7ddb8e8aa432052d2` reproduces all 256 public pairs (keyrec, rounds=4). The public
plaintexts form a chosen delta-set saturated in state byte 0. The integral attack enumerates AT MOST
41472 candidate keys, which is < 2^16, recovering K. Pareto point (rounds=4, work_log2=16), bits_lost=112.

## Reproducible evidence (experiment `integral`, source `attack.py`)
`attack.py` READS the protected target.json from the sandbox and runs the attack BLIND on those protected pairs (not given the key) and prints a JSON witness:
1. reads the protected pairs and ASSERTS the delta-set structure FROM the protected plaintexts (only byte 0 varies and is saturated over 0..255, the other 15 constant);
2. for each last-round-key byte j, computes S_j = { g : XOR over the 256 ciphertexts of INV_SBOX[ct[j]^g] == 0 };
   by the integral balance-after-three-rounds property the correct byte lies in S_j;
3. reports sizes |S_j| = (2,2,2,1,3,1,3,1,1,2,3,4,2,3,2,2) and their product 41472;
4. enumerates that Cartesian product (stopping at recovery), inverts each last-round key through the
   AES-128 key schedule, and recovers K, re-verifying it reproduces all 256 pairs.

## Enumeration count (upper bound, exact product)
The attack tests candidate full keys drawn from S_0 x ... x S_15; the number it enumerates is AT MOST
the product |S_0|*...*|S_15| = 41472 (early termination enumerates no more; the experiment measured
24292 <= 41472). Directed bound: 41472 < 65536 = 2^16, so work_log2 = 16 is an honest upper bound
(2^16 >= 41472). bits_lost = 128 - 16 = 112.

## Modeling assumption
The balance-after-three-rounds property is an exact combinatorial identity of AES over a byte-saturated
delta-set (Daemen-Rijmen, the Square attack), not probabilistic. The only data-dependent quantities are
the survivor sizes, which `attack.py` computes from the public ciphertexts; their product is the exact
upper bound on the enumeration. keyrec independently confirms the key.
