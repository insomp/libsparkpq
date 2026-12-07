# BLOOM-U fast verifier experiment

Research only. No change to proof format, statements, Fiat–Shamir challenges or parameter sets. No new security claim. SIMD selection is explicit and defaults to reference; the lab global backend/thread settings must be set before work starts, not changed concurrently. AVX2/AVX-512BW selected only when supported at runtime; other architectures use reference. First-fold zero padding is skipped only after checking actual column coefficients, never by assuming input zeros. Splitting each unsigned coefficient into byte halves permits exact signed 16-bit multiply-add; each half's total absolute sum is at most 256*32768*255 < 2^31. Modular reconstruction uses 64-bit arithmetic. The first and subsequent fold operations are compared against the old kernels and an independent exact oracle; worst-case coefficients, all-zero trailing block, nonzero trailing coefficient, different lengths, and multithreaded path included. Tests compare deterministic proof bytes across backends and reject tampered proofs/fees.

Run on a 16+ GiB x86-64 host after building native BLOOM with pinned upstream:
```
build/experiments/native_bloom/sparkpq_bloom_fold_equivalence
build/experiments/native_bloom/sparkpq_bloom_packed_scale 6 4 12 compare
```
One full ring and digest, one reference proof; verify exactly the same proof three times per available backend/thread combination. Reference uses four threads in exact benchmark; SIMD sweeps 1,2,4,8,16,32 bounded by reported hardware concurrency. Explicitly report unsupported CPU features, not fake results. Profile records recursion folding elapsed time within verifier; remaining time includes wrapper and other checks. Digest is timed separately; no caching of challenge-dependent folds. No GPU, digest algorithm replacement, or batch verifier in this step. No performance claim before CI finishes. Known sender-linkage failure remains.
