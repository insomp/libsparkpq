# Exact balance for many private inputs and outputs

The reference builds eight field-linear constraints for exact unsigned 64-bit payment balance over p = 65,437. It supports 1–100 inputs, 1–16 private outputs including zero change, and a single public total F covering the fee and transparent outputs. It exposes the coefficient arrays and right-hand sides in the shape of the experimental native `LinearConstraint`. No private amount or carry is revealed by the proposed relation. This reference evaluates public test vectors and makes no claim on zero knowledge, proof size or timing.

## Payment statement

For each input and private output, the caller supplies indices of its 64 already-constrained binary amount coefficients. This reference numbers input polynomials first, then outputs. A protocol must bind those *same* bits to the selected input coin or new output commitment. Witness values encode the actual amount. If a separate relation commits to `value - 1`, restore its offset in the balance statement. Usual monetary limits, coin eligibility, authority and per-coin nullifier uniqueness are separate checks. Calculate F in wide integer arithmetic and reject a total above the permitted monetary limit or above 2^64−1 before decomposing it. Multiple occurrences of the same input tag must be rejected within and across transactions. Balance alone cannot detect a duplicated coin.

With B = 256, let x_ij and y_ij denote limb j of input i and private output i. Each limb is a public linear combination of the corresponding eight hidden amount bits. Let F_j be the public limb. Set c_0 = c_8 = 0. For each j from 0 through 7, enforce

```
c_j + Σ_i x_ij − Σ_i y_ij − F_j − 256 c_(j+1) = 0 mod 65,437.
```

Each internal carry is `u_j - 128` where `u_j` is an unsigned byte assembled from constrained bits. Seven carry bytes require 56 binary coefficients. The reference puts them in one degree-64 witness polynomial. One additional zero-padding row constrains the upper eight bits by an 8-bit weighted sum equal to zero. It costs one linear constraint and relies on existing bitness enforcement. A backend allocating exactly 56 carry bits can omit that row. The honest carry range also allows a narrower encoding in fixed-shape specializations.

The eight balance rows contain `64*(inputs + private_outputs) + 112` coefficient terms in total. Each amount bit appears once. Each of the 56 carry bits appears twice. The padding row contains eight more terms. These counts exclude the proof system's bitness test and existing amount, ownership, nullifier and range constraints. The prototype adds one carry polynomial only when those bound amount bits already exist. Multi-input witnesses and their membership proofs still have their own costs.

## Why the field equations imply exact integer balance

Let s and t denote the numbers of inputs and private outputs. For **any** binary assignment, every carry is in [−128,127] and every amount or public limb is in [0,255]. The smallest possible signed residual over the supported shapes is `−128 − 16×255 − 255 − 256×127 = −36,975`. The largest is `127 + 100×255 + 256×128 = 58,395`. Both are strictly inside (−65,437,65,437). Every passing row therefore vanishes as an integer. Multiplying row j by `256^j` and summing cancels the internal carries. The fixed endpoints then give `Σ inputs = Σ private outputs + F` over the integers even when the sum of several inputs exceeds 2^64.

For any exactly balanced transaction, the low-limb equality makes the next carry integral at each step. If the current carry is in [−t,s−1], the numerator before division is at least `−256(t+1)+1` and at most `256s−1`. Every multiple of 256 in this interval gives a new carry in [−t,s−1]. Starting at zero preserves this invariant. Exact overall balance gives the final carry zero. Across the allowed dimensions the honest interval stays within [−16,99].

## Reproduce

Run `python3 balance.py` from this directory. Standard-library Python is sufficient. The fixed-seed test covers all 1,600 input/output count pairs, valid sums, corrupted amount bits and carry bits, extreme carries and residuals, exports to canonical field coefficient arrays, malformed padding, zero change, and public-total overflow. It rejects deliberately invalid balances that a single scalar equality modulo p or a wrapped 64-bit sum would accept. The run's output is preserved in `results.txt`.
