# Shared-fold shielded payments with two signers

S3T3 is the experimental three-input, four-output proof on the research branch. Three inputs from one funded set share the public membership computation. Two different signing processes authorize the transaction. The wallet, diversified addresses, two-row commitments, and packed 48-byte nullifiers use the v6 note format. A v7 spend of an existing v6 note emits the same nullifier for every authorized signer pair.

The [research paper](paper.pdf) and its [LaTeX source](paper.tex) describe the protocol and funded experiments. The [benchmark results](benchmark.md) compare proof sizes and timings against v6 at 512 and 16,777,216 headers.

The [updated paper](../shielded-v8/paper.pdf) compares this atomic three-asset payment with v8 payments that spend a single note and pay the fee in that note’s asset.

## What the proof checks

Each input has a private index in the same authenticated set. The membership statement binds the selected note to its nullifier, refreshed value commitment, and two distinct authorized roles. At each recursion level the verifier hashes the transaction intent, level and all three ordered input transcripts before drawing the common challenge. It folds one public matrix, then applies each input's public commitment adjustment. The typed balance argument checks one integer conservation equation per asset with the public fee charged to native FIRO. The two signers review the same intent using independent keys and recompute the common terminal challenge from their ordered commitments.

The membership, balance and signer responses use that one terminal challenge. A rejected response restarts the joint attempt with fresh randomness. Reuben’s common fold is the shared operation. This extension retains a separate commitment and response vector per input as well as the typed balance and two device responses. Its wire size and retry behavior therefore differ from Reuben’s shared-key, single-asset proof.

## Validation

The [binding controls](binding-controls.json) verify 2-of-3 pairs AB and AC against nine wallet-funded headers, and compare all three nullifiers with the v6 proof over the same notes. The verifier rejected 24 altered or unauthorized cases. These include a one-atom change to the fee, changing either a refreshed or an output commitment, swapping membership lanes, reusing a signer response, and mixing responses from different transactions. A separate [signer-response control](coordinator-control.json) alters a genuine response in transit. The coordinator rejects the assembled payment before writing it.

Two Firo regtest nodes confirmed AB and BC offline payments and a third v7 payment from 15 real historical notes. The [funded regtest record](https://github.com/insomp/firopq/blob/b6449712cd244baa4df0bda1af18ee94789f9e18/docs/shielded-v7/variable-funding-regtest.json) records pending and confirmed double-spend rejection across signer pairs and across both spend formats. Reconnecting a disconnected block restored the same state on both nodes.

## Reproduction

Build with the existing Linux native research configuration and the pinned BLOOM input. With CMake testing enabled, the following commands build the transfer tool, wallet and regression tests. Substitute the build directory used at configure time.

```sh
cmake --build build --target sparkpq_shielded_v7_suite --parallel 2
ctest --test-dir build -R 'v7' --output-on-failure --no-tests=error
python3 experiments/native_bloom/shielded_scale_v6_bench.py \
  --proof-version 7 --bin-dir build/experiments/native_bloom \
  --population 16777216 --funding-atoms 123456789 123456789 7000013 \
  --native-fee-atoms 1000000 --usdc-change-atoms 1 --result v7-2p24.json
```

The whole-payment benchmark generates three wallet-issued input notes, pays the offline recipient at two issued addresses, returns one test USDC atom as change, and verifies in a fresh process after deleting the signing workspace. The other headers in the requested population are deterministic synthetic coins. Each header occupies eight ordered role-pair columns. At 16,777,216 headers the independent verifier must report one first pass across 134,217,728 columns and seven recursion levels. The separate Firo regtest exercises actual chain state, mempool validation and block connection with a smaller funded history.

The benchmark independently parses the emitted wire lengths. The proof-body total counts the entire membership block, common challenge, balance proof and signer responses. The serialized proof also counts the four outer four-byte field lengths. The signed payment frame additionally carries the fee, nullifiers, commitments, device public keys and encrypted output notes. Complete Firo transaction sizes are recorded by the two-validator test.

## Security scope

This is a research proof and a regtest-only consensus rule. The v6 [parameter audit](../shielded-v6/range-conditions.csv) shows the membership modulus falls below the manuscript’s sufficient Q1 bound at depth seven. The new shared transcript, joint rejection sampling and malicious-signer model need their own soundness and privacy analyses. The tests establish observed behavior and measured sizes.
