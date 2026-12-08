# Packed spend tags and two-device joint proofs

This research suite redeems a fixed-denomination note using any two of three independently keyed signers. A tracking wallet can scan a reusable address and open incoming notes. Each device checks an operator-approved context, derives its own diversified authorization key, and retains its signing secret in a separate process. Both approved roles must belong to the same hidden funded note.

At **2²⁴ distinct headers**, the optimized JFS2 proof measured **103,025 bytes**, down from 108,081 bytes. It exceeded the 20 KiB target by 82,545 bytes. Two headers were backed by funded notes.

The second proof format, JFS2, specializes the fixed public amount and uses a shorter, canonically rounded membership witness. The verifier can read either proof version. A coin has one spent tag across both formats. [Paper-guided optimization and matched benchmarks](paper-optimization.md)

The membership statement selects a record and an ordered pair of distinct roles. Its nine rows bind the tracking key, the funded and refreshed commitments, eight public input lanes packed into one row, and both role-key differences. To derive the tag, take eight binary polynomials from the public coin, multiply each by its corresponding linear image of the private tracking preimage, sum the products modulo 65437, then publish the 64 high bytes. The proof constrains the low bytes and their upper bounds, including the last partial bucket. Both pairs spending the same coin derive the same tag.

The membership prover and two signing processes each commit before computing one shared terminal Fiat–Shamir challenge. The challenge binds the spend intent and the three ordered local prechallenge hashes. Each participant independently derives it. An abort restarts all three with fresh randomness. The wire stores one challenge and three response blocks. The verifier reconstructs all three transcripts and checks the common challenge. Approval keys, fee, exit, authenticated pool root and prevout are included in the intent.

## Original shared-challenge proof (JFS1)

Two senders paid one offline address in each trial. AB spent the first note. AC then generated a fresh, cryptographically valid spend of that note at a new root with a different destination. The local ledger rejected its repeated tag. After B and C restored the tracking wallet from their backups, BC spent the second note. The regtest carrier and the scale fixtures are measured separately.

The proof includes the common challenge, all three responses and their framing. The spend frame adds 712 bytes including the tag, public commitment and authorization keys. A full Firo transaction also carries host state and UTXO data.

| Population | Distinct note records or headers | Funded notes | Signer-pair columns | Accepted spends sampled | Median proof B | Median spend frame B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Funded protocol | 2 | 2 | 64 | 6 | 104,448.5 | 105,160.5 |
| Periodic copy of funded columns | 2 | 2 | 16,777,216 | 6 | 107,554.5 | 108,266.5 |
| Distinct synthetic cover, depth 6 | 2,097,152 | 2 | 16,777,216 | 2 | 107,547.5 | 108,259.5 |
| Distinct synthetic cover, depth 7 | **16,777,216** | **2** | **134,217,728** | **2** | **108,081** | **108,793** |

At 2²⁴ distinct headers the median proof exceeded the 20,480-byte target by **87,601 bytes**. The median complete frame exceeded it by **88,313 bytes**. The membership response was about 59.5 kB and each device contributed about 24.3 kB. In this codec even the minimum z1 and z2 encoding in the two device responses consumes 26,432 bytes. Seed packing or removing framing alone cannot reach the target.

The funded and periodic medians use the three independent trials in trials.csv, each with two accepted spends and a separately verified AC retry. The two distinct populations each used one fresh three-spend trial. Randomized rejection sampling changes both the proof length and the number of attempts. The 64-column periodic optimization and synthetic first-fold optimization make these timings specific to their respective fixtures. In particular, the 2²⁴ distinct headers are publicly distinguishable as two real deposits and 16,777,214 artificial records. This size run provides no network anonymity measurement.

[Three-trial funded and periodic measurements](trials.csv) · [Distinct-header methodology, timings and raw results](distinct-cover.md) · [Depth 7 breakdown, timings and sampling controls](distinct-k7/measurement.md)

The funded/ and periodic-k6/ directories preserve the initial single-trial runs. Their measurements are separate from trials.csv.

## Reproduction

Use the pinned BLOOM source and toolchain from the funded-threshold workflow. The wallet target requires OpenSSL 3.5 or the pinned liboqs configuration. Under Linux run the following commands from the repository root.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DSPARKPQ_BUILD_NATIVE_BLOOM=ON \
  -DSPARKPQ_BUILD_PQ_WALLET=ON -DSPARKPQ_BUILD_DURABLE_STATE=OFF \
  -DSPARKPQ_BLOOM_SOURCE_DIR="$PWD/bloom-lrs"
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
for k in 0 6; do
  python3 experiments/native_bloom/threshold_bench.py --packed --proof-version 1 --recursion "$k" \
    --bin build/experiments/native_bloom/sparkpq_packed_threshold_bench --results "results-$k"
done
for k in 6 7; do
  python3 experiments/native_bloom/threshold_bench.py --packed --proof-version 1 --cover distinct --recursion "$k" \
    --bin build/experiments/native_bloom/sparkpq_packed_threshold_bench --results "distinct-$k"
done
```

The library test models spent-tag admission. The FiroPQ two-node test separately checks deposits, mempool admission, block acceptance and UTXO accounting on its regtest carrier. V3 and V4 have different funding domains, carrier scripts and bootstrap outpoints. The benchmark profiles also use distinct transcript domains, and the Firo verifier accepts the funded profile only.

The rank-eight binary-input function, correlated secret/public key relations, and multi-party composition are experimental. Their chosen-input pseudorandomness, unlinkability across adversarial payments, malicious-abort security and post-quantum security level remain open research questions. The measurements do not establish production security.
