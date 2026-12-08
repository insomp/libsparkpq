# One-input payments with two of three signers

Version 8 spends one shielded note into a recipient note and a change note. The sender chooses the amounts in atomic units. Both outputs and the public fee must use the input asset, chosen from native regtest FIRO, test USDC and test USDT. Change may be zero. The public fee identifies the asset even though recipients’ amounts are encrypted.

Two separately keyed signer processes authorize the same payment intent. One membership proof binds the funded note, refreshed commitment, signer roles and v6-format nullifier. The value proof opens both rows of all three commitments to the public asset and proves `input = recipient + change + fee` as an integer equation. Changing the fee requires fresh approvals.

The [updated paper](paper.pdf), [LaTeX source](paper.tex) and [benchmark results](benchmark.md) compare v8 with v6 and v7. The [Firo integration](https://github.com/insomp/firopq/tree/research/packed-joint-threshold/docs/shielded-v8) describes native fee payment, miner claims for token fees, and two-node testing.

## Reproduce a payment and measure the proof

From the library root, use a configured Release build with the pinned BLOOM sources and the PQ wallet enabled. Each invocation creates a funded note, pays an offline diversified address, obtains two independent approvals and verifies the payment in a fresh process after the signing workspace has been removed. Choose `FIRO`, `USDC` or `USDT` and a new result filename for each trial. Use `--population 512` for a short run.

```sh
cmake --build build --parallel 2 --target sparkpq_shielded_v8_suite
ctest --test-dir build --output-on-failure -R 'v8' --no-tests=error
python3 experiments/native_bloom/shielded_scale_v8_bench.py \
  --bin-dir build/experiments/native_bloom --asset USDC \
  --population 16777216 --result usdc-2p24.json
```

The benchmark counts the serialized membership proof, balance proof, two signer responses, challenge and field lengths against 20,480 bytes. The full payment frame also carries two encrypted output notes and public fields. The scale experiment uses one wallet-issued note and deterministically generated cover notes. The funded regtest uses a smaller chain history and validates the actual transactions on two nodes.
