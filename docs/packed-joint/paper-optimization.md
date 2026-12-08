# Paper-guided optimization for funded two-of-three spends

The specification's weighted decomposition and its treatment of a public amount apply to this fixed-denomination redemption. JFS2 reduces the hidden membership witness from 289 to 258 polynomials. It also reconstructs a public polynomial in each of the three response blocks. A version-specific intent binds the signers' approvals and the public proof. Both formats use precisely the same tag for the same note.

| Change | Effect in this implementation |
| --- | --- |
| Public denomination and deterministic refresh | Substitute the known value and refreshed commitment into the membership statement. Keep the funded commitment's blinding and a constrained unit polynomial. Save 24 witness polynomials. |
| Weighted remainder | Use eight remainder planes and one correction plane in place of eight remainder and eight slack planes. In bucket 255 the highest bit has effective weight 29. This covers exactly 0 through 156, the canonical last-bucket range modulo 65,437. Save seven witness polynomials. |
| Recover a verifier-computable transcript field | The verifier already computes a 64-coefficient polynomial to check each response block. Omit that field and absorb its recomputed value in the transcript. Saved size is exactly 768 bytes across the three participants. |
| Parallel recursive folding | Run eligible folds in the large distinct-header fixture with a bounded per-ring worker budget. Serial and parallel kernels produce the same proof bytes under the same coins and challenge. |

The verifier constrains the binary unit polynomial to have constant coefficient 1 and coefficient sum 1. The weighted remainder was checked for every residue of the field. Tests also cover malformed witnesses and format substitution. JFS1 and JFS2 carry identical nullifiers across the same funded pool. A second signer pair can therefore generate a valid alternate-format proof and the node still rejects the spent tag.

## 20 KiB target at 2²⁴ distinct headers

The earlier joint proof measured **108,081 bytes**. The optimized proof measured **103,025 bytes**. The 5,056-byte reduction is **4.68%**. The new proof remains **82,545 bytes above the 20,480-byte target**. Each value is the median of the two accepted spends in a separate randomized run at the same dimensions.

| Spend, JFS2 | Joint proof B | Complete spend frame B | Attempts | Prove s | Warm verify s | Admission |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| AB, first note | 103,009 | 103,721 | 20 | 83.296 | 3.091 | Accepted |
| AC, fresh first-note retry | 103,041 | 103,753 | 2 | 32.640 | 2.080 | Repeated tag |
| BC, second note | 103,041 | 103,753 | 2 | 35.703 | 2.413 | Accepted |

A funded membership response still occupies about 55,000 bytes and the two device responses about 24,000 bytes apiece. The accepted JFS2 spends had a median proving time of 59.499 s and warm verification time of 2.752 s. Proving includes preparation and all sampling retries. The earlier 40.185 s proving median came from two and four attempts. This sample cannot establish a change in prover speed.

The 16,777,216 headers consist of two genuine wallet notes and 16,777,214 synthetic records with identifiable keys. Six signer orders and two padding choices per header yield 134,217,728 columns. A separate valid-frame replay measured the change in the fold schedule on identical bytes. Warm verification decreased from 3.426 s to 2.348 s with four workers on the later folds. Cold timings including the 1 GiB lookup were 33.997 s and 32.448 s, with one observation per schedule.

[Raw JFS2 spends](paper-results/distinct-k7/spends.csv) · [Exact-frame replay, digest, method and timings](paper-results/distinct-k7/verification.md) · [JFS1 reference run](distinct-k7/measurement.md)

## Comparison at the manuscripts' set size

At 2¹⁵ distinct headers, including two funded notes, three matched two-payment trials yielded a median of **106,532 bytes for JFS1 and 101,481 bytes for JFS2**. The optimized format took 1.080 s to prove and 133.67 ms to verify with the public lookup in memory, at a median of 4.5 attempts. This matches the papers' header count. The two-device authorization, statement, parameters and machine differ.

For the interpretation of 2²⁴ as signer-pair columns, the separate distinct-header run contained 2²¹ headers, two funded. Its JFS2 medians were 102,559 bytes for the proof and 103,271 bytes for the frame. [Raw mixed-version and single-profile measurements](paper-results/cross-size/all-public-spends.csv) · [Medians](paper-results/cross-size/summary.csv)

## Matched funded runs

Three trials at each depth each funded two notes to one offline address. Two histories per trial used those same coins in opposite proof-version orders. Within each history AB and BC were accepted and AC's fresh cross-version proof was rejected. The table uses the six accepted proofs per version per profile. A frame includes 712 additional bytes of public fields and framing.

| Profile | JFS1 median proof B | JFS2 median proof B | Difference B | JFS2 median spend frame B |
| --- | ---: | ---: | ---: | ---: |
| Funded profile, 2 notes | 104,444 | 99,442.5 | 5,001.5 | 100,154.5 |
| 2²⁴ repeated policy columns, 2 notes | 107,564.5 | 102,543.5 | 5,021 | 103,255.5 |

[Raw spends, trials and conflicting tags](paper-results/funded-and-periodic.csv) · [Paired proof-size comparison](paper-results/paired.csv)

## Scope of the manuscripts

Reuben's *PQ Spark protocol*, §§1.6 and 1.11 (pp. 5–7 and 12–13), describes an eight-polynomial uniform public input, a separately committed nullifier key, and a 48-byte tag. Its table models a 31.3 KiB compressed single-wallet one-input, two-output proof. This two-device carrier retains its 64-byte packed tag and fixed-denomination transparent redemption. The manuscripts do not specify the two-device authorization protocol.

The later implementation results on pp. 1–2 of *PQ Spark prover and verifier timings* report a 34.5 KiB uncompressed one-input, two-output proof at 2¹⁵ and a 44.8 KiB two-input proof. Matrix expansion and set construction are excluded. The later pages explicitly identify their earlier figures as estimates. They also distinguish the paper's unimplemented commitment compression from the measured uncompressed implementation. The timing paper also excludes constant-time sampling, wallet encryption and consensus from its measurements. JFS2's transcript reconstruction does not use the high-bits compression of Lemma C.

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
