# Shielded two-of-three transfers of FIRO, test USDC and test USDT

This regtest research suite spends three notes and creates four encrypted notes. It supports native FIRO with eight decimal places and two fixed test asset identifiers, USDC and USDT, with six. Firo consensus verifies the proof and collects the public miner fee from its native reserve. The initial funding amounts are public. Subsequent payments hide each note's amount, asset type and input index in the proof.

At 2²⁴ distinct headers, three verified transfers measured 270,070–270,127 proof bytes. The median was **270,112 bytes**, exceeding the 20 KiB target by **249,632 bytes**. The median full shielded payment frame was 281,128 bytes. [Benchmark and timings](scale.md) · [Per-trial data](scale.csv)

## What the verifier checks

Each input has a 64-byte packed Module-LWR nullifier, a fresh value commitment and a one-out-of-many proof. The proof binds five facts to the same ledger entry: its one-time tracking key, funded value commitment, tag factors and two distinct authorized signer roles. The difference between the funded and fresh commitments must be generated solely by the difference of their blinders. This binds the fresh opening used in the balance equations to the funded amount and asset.

The balance proof checks all three fresh inputs and all four actual output commitments. Each opens to one of three asset types and one unsigned 64-bit amount. The integer balance equations conserve USDC and USDT independently, and charge the public fee to FIRO. Zero terminal carries exclude wraparound. The signed intent binds the network, prior carrier outpoint and state root, ordered note headers, fee, nullifiers, fresh commitments, ephemeral device keys and all four encrypted outputs.

Each selected device reads only its own master signing key and must have locally approved the same transaction digest. One value prover and two device processes generate three responses to a common Fiat–Shamir challenge. This authorization also binds all three ordered membership proofs. The payment frame thus contains three membership proofs and one joint balance-and-authorization transcript. The coordinator holds the tracking and value openings. The tests use two separately launched signing processes on one machine.

An offline recipient uses an ML-KEM-768 receiving key. Each 2,473-byte public note contains fresh tracking and role keys, a typed value commitment and an authenticated encrypted opening. The wallet checks the commitment when it recovers the type, amount and blinding. Recovered outputs can fund a later shielded transfer.

## Reproduce

Use the Linux native wallet build in the [research workflow](../../.github/workflows/funded-threshold.yml). Run the following from the library checkout. The benchmark takes a fresh result path, generates its own ephemeral wallet records, and publicly verifies the resulting frame.

```sh
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure -R '^sparkpq_shielded_' --no-tests=error
python3 experiments/native_bloom/shielded_scale_bench.py \
  --bin-dir build/experiments/native_bloom --population 16777216 --result shielded-2p24.json
```

The large benchmark uses three wallet notes plus deterministic synthetic headers, with eight ordered signer columns per header. The node's bounded regtest carrier holds up to 63 historical encrypted notes. Spending history, fees, transaction shape and timing remain public. The 289-polynomial membership proof retains the earlier research modulus. At depth seven the paper's sufficient Q1 calculation requires at least 20,031,329,506, compared with the implemented 4,294,564,873. Concrete security and malicious-participant privacy of the composed protocol remain unestablished. [Parameter arithmetic](../packed-joint/paper-audit/range-conditions.csv) · [Two-node consensus regtest](https://github.com/insomp/firopq/tree/research/packed-joint-threshold/docs/shielded-three-assets/)
