# Paper-guided optimization for funded two-of-three spends

The specification's weighted decomposition and its treatment of a public amount apply to this fixed-denomination redemption. JFS2 reduces the hidden membership witness from 289 to 258 polynomials. It also reconstructs a public polynomial in each of the three response blocks. A version-specific intent binds the signers' approvals and the public proof. Both formats use precisely the same tag for the same note.

| Change | Effect in this implementation |
| --- | --- |
| Public denomination and deterministic refresh | Substitute the known value and refreshed commitment into the membership statement. Keep the funded commitment's blinding and a constrained unit polynomial. Save 24 witness polynomials. |
| Weighted remainder | Use eight remainder planes and one correction plane in place of eight remainder and eight slack planes. In bucket 255 the highest bit has effective weight 29. This covers exactly 0 through 156, the canonical last-bucket range modulo 65,437. Save seven witness polynomials. |
| Recover a verifier-computable transcript field | The verifier already computes a 64-coefficient polynomial to check each response block. Omit that field and absorb its recomputed value in the transcript. Saved size is exactly 768 bytes across the three participants. |
| Parallel recursive folding | Run eligible folds in the large distinct-header fixture with a bounded per-ring worker budget. Serial and parallel kernels produce the same proof bytes under the same coins and challenge. |

The verifier constrains the binary unit polynomial to have constant coefficient 1 and coefficient sum 1. The weighted remainder was checked for every residue of the field. Tests also cover malformed witnesses and format substitution. JFS1 and JFS2 carry identical nullifiers across the same funded pool. A second signer pair can therefore generate a valid alternate-format proof and the node still rejects the spent tag.

## Matched funded runs

Three trials at each depth each funded two notes to one offline address. Two histories per trial used those same coins in opposite proof-version orders. Within each history AB and BC were accepted and AC's fresh cross-version proof was rejected. The table uses the six accepted proofs per version per profile. A frame includes 712 additional bytes of public fields and framing.

| Profile | JFS1 median proof B | JFS2 median proof B | Difference B | JFS2 median spend frame B |
| --- | ---: | ---: | ---: | ---: |
| Funded profile, 2 notes | 104,444 | 99,442.5 | 5,001.5 | 100,154.5 |
| 2²⁴ repeated policy columns, 2 notes | 107,564.5 | 102,543.5 | 5,021 | 103,255.5 |

[Raw spends, trials and conflicting tags](paper-results/funded-and-periodic.csv) · [Paired proof-size comparison](paper-results/paired.csv)

## Scope of the manuscripts

Reuben's *PQ Spark protocol*, §§1.6 and 1.11 (pp. 5–7 and 12–13), describes an eight-polynomial uniform public input, a separately committed nullifier key, and a 48-byte tag. Its table models a 31.3 KiB compressed single-wallet one-input, two-output proof. This two-device carrier retains its 64-byte packed tag and fixed-denomination transparent redemption. The manuscripts do not specify the two-device authorization protocol.

The later implementation results on pp. 1–2 of *PQ Spark prover and verifier timings* report a 34.5 KiB uncompressed one-input, two-output proof at 2¹⁵ and a 44.8 KiB two-input proof. Matrix expansion and set construction are excluded. The later pages explicitly identify their earlier figures as estimates. They also distinguish the paper's unimplemented commitment compression from the measured uncompressed implementation. JFS2's transcript reconstruction does not use the high-bits compression of Lemma C.

At the 2²⁴-header benchmark's recursion depth, the optimized member's modulus is 4,294,564,873. Applying the range calculation on pp. 5–6 of *PQ Spark: soundness of the multi-input transaction proof* to its actual dimensions gives a sufficient Q1 threshold of 16,951,621,459. Q2 passes. The separate sign check, structured first-message key and joint rejection argument in that draft also differ from this implementation. This research format has no established security level for real funds. [Reproducible modulus and witness audit](paper-audit/README.md)

## Reproduce

Follow the pinned native build from the parent README, then run the matched-version scenario.

```sh
tool=build/experiments/native_bloom/sparkpq_packed_threshold_bench
python3 experiments/native_bloom/threshold_bench.py --packed --mixed-versions \
  --bin "$tool" --results mixed-funded
python3 experiments/native_bloom/threshold_bench.py --packed --proof-version 2 \
  --cover distinct --recursion 7 --bin "$tool" --results jfs2-distinct-k7
```
