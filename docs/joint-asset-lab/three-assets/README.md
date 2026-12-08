# FIRO, test USDC and test USDT

JAL version 3 proves a three-input, four-output operation over three distinct asset types. FIRO uses eight decimal places. The two locally defined test tokens each use six. The registry and its order are bound to the proof parameters. Only FIRO can pay the fee. Earlier v1 and v2 statements continue to use the two-asset verifier.

| Asset | Input | Outputs | Fee |
| --- | ---: | ---: | ---: |
| Native regtest FIRO | 1.00 | 0.99 | 0.01 |
| Test USDC | 100 | 60 + 40 | 0 |
| Test USDT | 80 | 80 | 0 |

Each note commitment binds a single asset selector, a 64-bit amount and independent blinding. The proof enforces exact balances for each asset across eight byte positions, with zero incoming and outgoing carries at the endpoints. The public statement contains the fee, transaction context, seven commitments and three distinct public policy keys. The proof witnesses the selected two keys in a single fixture process. The repeated laboratory ring does not demonstrate funded anonymity at 2²⁴.

The native test generated nine proofs, three per signer pair. The median was **48,091 proof bytes** plus a **1,708-byte public statement**, with 249.310 ms proving and 97.359 ms verification. Proofs ranged from 48,077 to 48,126 bytes. The native suite also rejected charging either token for the FIRO fee, moving value between USDC and USDT, creating token value, a USDC output sum exceeding its input by exactly 2⁶⁴, invalid asset selectors and incorrect signers. [Native measurements](native.csv)

Nine independent trials on the separate hinted-encoding engine yielded a median of **44,598 proof bytes**, 3,493 bytes smaller. Proving took a median 254.125 ms and verification 123.186 ms. The 1,708-byte statement brings the median to 46,306 bytes. This experiment exercises the fixed-size relation. The Firo verification RPC uses the native encoding. [Hinted measurements](hinted.csv)

To reproduce from a native research build, supply a fresh output directory. The tool runs each signer pair once per round and checks invalid witnesses after the valid proofs.

```sh
build/experiments/native_bloom/sparkpq_joint_asset_lab_tool ./three-asset-fixtures v3 3
```

For the hinted profile, follow the pinned checkout instructions in the [two-asset reproduction guide](../compact/README.md) and pass `v3 3` to `reproduce-hinted.sh`.

## Checking a disclosed funded transfer

The research CLI can bind the seven openings to a transaction intent computed by an external regtest ledger. The ledger supplies the asset and amount for each input and output and checks the FIRO miner fee. A public sidecar contains the 1,348 bytes needed to open the seven blinded commitments. A separate policy fingerprint allows an owner to register the intended three public keys before funding. This fixture keeps all three test keys under one locally generated seed.

The CLI command `init-funded3-policy` creates the seed and returns its public fingerprint. `prove-funded3` takes the external intent and seed. `verify-funded3` checks the same intent, seven ledger-derived asset and amount pairs, the openings and the expected policy fingerprint. The Firo test anchors the sidecar digest on-chain and uses ordinary wallet signatures to authorize spending the actual UTXOs. The sidecar reveals the amounts and asset types to the overlay verifiers. [Firo funded regtest](https://github.com/insomp/firopq/tree/research/packed-joint-threshold/docs/three-asset-regtest/)
