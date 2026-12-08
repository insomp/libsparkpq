# Packed spend tags and two-device joint proofs

This research suite redeems a fixed-denomination note using any two of three independently keyed signers. A tracking wallet can scan a reusable address and open incoming notes. Each device checks an operator-approved context, derives its own diversified authorization key, and retains its signing secret in a separate process. Both approved roles must belong to the same hidden funded note.

The membership statement selects a record and an ordered pair of distinct roles. Its nine rows bind the tracking key, the funded and refreshed commitments, eight public input lanes packed into one row, and both role-key differences. To derive the tag, take eight binary polynomials from the public coin, multiply each by its corresponding linear image of the private tracking preimage, sum the products modulo 65437, then publish the 64 high bytes. The proof constrains the low bytes and their upper bounds, including the last partial bucket. Both pairs spending the same coin derive the same tag.

The membership prover and two signing processes each commit before computing one shared terminal Fiat–Shamir challenge. The challenge binds the spend intent and the three ordered local prechallenge hashes. Each participant independently derives it. An abort restarts all three with fresh randomness. The wire stores one challenge and three response blocks. The verifier reconstructs all three transcripts and checks the common challenge. Approval keys, fee, exit, authenticated pool root and prevout are included in the intent.

## Initial measurements

The adjacent directories contain full CSV output, including the fresh AC retry and joint-prover attempt counts. Medians below use the two accepted spends, AB and BC, from one run. The proof includes its shared challenge, three responses and their framing. The spend frame adds 712 bytes for public fields and framing. A Firo transaction also carries host state and UTXO data.

| Test | Funded note records | Logical signer-pair columns | Median proof B | Median spend frame B |
| --- | ---: | ---: | ---: | ---: |
| Funded protocol profile | 2 | 64 | 104,451 | 105,163 |
| Periodic size benchmark | 2 | 16,777,216 | 107,564 | 108,276 |

The periodic profile repeats 64 columns. Conformance tests compare its output to explicit dense materialization under the same digest. Each ledger note has six genuine ordered role-pair choices. Column count and funded-note count therefore measure different things.

The 20 KiB budget is 20,480 bytes. In the periodic run the median proof exceeded it by 87,084 bytes. One shared challenge saves two 32-byte seeds. With the current response codec the two signer bodies alone require at least 26,432 bytes for their z1 and z2 vectors.

## Reproduction

Use the pinned BLOOM source and toolchain from the funded-threshold workflow. The wallet target requires OpenSSL 3.5 or the pinned liboqs configuration. Under Linux run the following commands from the repository root.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DSPARKPQ_BUILD_NATIVE_BLOOM=ON \
  -DSPARKPQ_BUILD_PQ_WALLET=ON -DSPARKPQ_BUILD_DURABLE_STATE=OFF \
  -DSPARKPQ_BLOOM_SOURCE_DIR="$PWD/bloom-lrs"
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
for k in 0 6; do
  python3 experiments/native_bloom/threshold_bench.py --packed --recursion "$k" \
    --bin build/experiments/native_bloom/sparkpq_packed_threshold_bench --results "results-$k"
done
```

The library test models spent-tag admission. The FiroPQ two-node test separately checks deposits, mempool admission, block acceptance and UTXO accounting on its regtest carrier. V3 and V4 have different funding domains, carrier scripts and bootstrap outpoints. The benchmark profiles also use distinct transcript domains, and the Firo verifier accepts the funded profile only.

The rank-eight binary-input function, correlated secret/public key relations, and multi-party composition are experimental. Their chosen-input pseudorandomness, unlinkability across adversarial payments, malicious-abort security and post-quantum security level remain open research questions. The measurements do not establish production security.
