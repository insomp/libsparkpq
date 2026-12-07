# Commitment rounding and response hints

Run from `experiments/native_bloom/packed_offline_two` on a 64-bit Linux machine with the parent experiment’s build dependencies.

```sh
FOLD_THREADS=2 bash reproduce.sh new-hint-results 0 --hint-ablation
FOLD_THREADS=4 bash reproduce.sh new-full-size-hint-results 6 --hint-ablation
```

The recursion level may range from 0 to 6. The number of ring positions is 64 × 8 to the power of the level. Each run includes 64 funded native outputs. Larger rings add deterministic synthetic entries. Level 6 uses 16,777,216 resident positions and an 8 GiB packed ring. Each CSV row records the ring size and byte count reported by the public verifier.

The script builds pinned dependencies, creates 64 funded outputs, and spends two independently funded coins received at one offline address in both orders. Each configuration uses the same receipts, destinations, public ring, bounded rounding relation (124 witness polynomials) and 64-byte tags. It samples fresh proof randomness for each spend. The signed message binds the drop count and rounding modulus. The raw ring uses 512 bytes per member. Each payload below contains the ANH1 proof and its 64-byte tag. The outgoing encrypted wallet envelope is separate.

The experiment varies the number of low bits omitted from each coefficient of the ABDLOP first commitment. The published high part has 21 × 64 coefficients. The verifier reconstructs the rounded masking commitment using a shortened second response vector and signed hints. Its rounding step `HINT_GAMMA` remains 10,348. The runs keep the rank, response distributions, norm-check code and other profile inputs fixed. The bound produced by that code increases with the number of dropped bits.

Measurements in the table below use level 0 and 64 funded members.

| Low bits dropped | First commitment | Median hint bits | Median proof + tag | Median observed combined norm | Verifier norm limit |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 6 | 4,368 B | 3,769 | 30,033 B | 667,238 | 1,284,779 |
| 8 | 4,032 B | 3,786 | 29,706 B | 670,351 | 1,782,059 |
| 10 | 3,696 B | 4,139.5 | 29,417.5 B | 784,283 | 3,771,179 |

The four frames per profile passed public verification, fresh reuse rejection and altered-spend checks. The larger hints partly offset the commitment savings at ten dropped bits. The measured medians differ by 327 and 615.5 bytes from the six-bit profile. Fresh wallet generation and prover randomness produce different frames on each run. The per-proof observations behind the table are in `measurements.csv`. The output directory contains the public funding evidence, proof frames, and matching measurements for that run.

The measured combined squared norm adds the squared norm of the transmitted partial second response to squared centered residuals for the reconstructed commitment coordinates. The verifier compares this quantity with the square of the reported norm limit. A larger allowed residual changes the binding and extraction analysis. Successful public verification provides a correctness test. These measurements supply neither a security estimate for the alternatives nor a proof-size measurement at 16,777,216 members.
