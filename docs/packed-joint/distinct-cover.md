# Distinct-header size benchmarks

Each row reports the median of the accepted AB and BC spends in one fresh two-payment run. Both runs had two funded notes. Eight role-major columns per note represent the six distinct ordered signer pairs and two duplicates. The depth-six run puts 2²⁴ columns through BLOOM. The depth-seven run puts 2²⁴ distinct note headers through the same proof statement.

| Depth | Distinct headers | Policy columns | Proof B | Spend frame B | Proof excess over 20 KiB | Prove s | Warm verify s |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 6 | 2,097,152 | 16,777,216 | 107,547.5 | 108,259.5 | 87,067.5 B | 6.641 | 0.650 |
| 7 | 16,777,216 | 134,217,728 | 108,081 | 108,793 | 87,601 B | 40.185 | 3.648 |

[Depth 6 raw spends](distinct-k6/spends.csv) · [Depth 7 raw spends](distinct-k7/spends.csv)

Synthetic owner keys encode a distinct ordinal and a reserved marker. Their value commitments are zero and they reuse the first funded note's three-role policy. For every synthetic header the generator evaluates the canonical SHAKE128 rank-eight packed input. These choices make the synthetic members identifiable. They allow proof-capacity measurements while limiting the number of funded spending candidates to two.

Each verifier binds the generator domain, dimensions, funded count and complete admitted base columns in its public digest. It regenerates the synthetic inputs from that descriptor. At depth seven, the uncompressed logical matrix is 144 GiB. A process uses a 1 GiB packed-input lookup and a 2 GiB first-fold output, precomputes common linear terms and uses the ordinary BLOOM folds for subsequent stages. At depths one and two, a test explicitly constructs every column and checks the funded positions, packed SHAKE bits and byte-identical proofs from the dense kernel under the same digest.

Both runs used GCC 14.2.0, C++20 Release, Boost 1.89.0 and OpenSSL 3.5.9 on Linux x86-64 with an AMD EPYC 9V74 processor. Proving includes the per-process lookup construction. The timed verification can reuse the immutable lookup in memory. A fresh controls process verifies AB's serialized proof and rebuilds the lookup. The full harness took 45.014 s at depth six and 224.687 s at depth seven. Linux `RUSAGE_CHILDREN.ru_maxrss` reported 462,008 and 3,439,364 KiB respectively, the high-water mark for an individual descendant.

```sh
for k in 6 7; do
  python3 experiments/native_bloom/threshold_bench.py --packed --proof-version 1 --cover distinct --recursion "$k" \
    --bin build/experiments/native_bloom/sparkpq_packed_threshold_bench --results "distinct-k$k"
done
```
