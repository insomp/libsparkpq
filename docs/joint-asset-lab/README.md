# Joint asset and authorization proof laboratory

[Three-asset FIRO, test USDC and test USDT experiment](three-assets/README.md)

[Compact witness follow-up, IEEE paper, raw runs and masked-response accounting](compact/README.md). The default generator now uses v2. Pass `v1` explicitly to reproduce the original profile described below.

Research component, 8 December 2026. The experiment uses the native binary-witness BLOOM relation to prove a joint two-input/two-output opening over two fixed asset classes and knowledge of two out of three independent signing-key preimages. The three public keys are part of the statement; the choice of two witnesses is internal to the proof. A single fixture generator holds the selected secrets. This does not implement a threshold signing protocol between mutually distrusting devices, address-derived ownership, a private payment, tags, a funded ledger, arbitrary assets, NFTs, or an anonymity set of distinct coins.

The verifier checks the four independently blinded commitments via a repeated public column (64 equal columns, 32 KiB auxiliary data) and uses linear constraints plus the upstream binary checks. Each note carries two 64-bit amount vectors, one bit for its asset label, two slack vectors, and 24 independent binary blinders. The amount for the unselected asset is constrained to zero. The selected amount may be zero. Both assets have independent exact radix-256 balance equations; the public fee applies only to class zero (FIRO in the example). The 16 equations have carries in [-4,3] and fixed zero endpoint carries. Their absolute integer residuals are below 65,437 so the field comparison cannot hide overflow. The public fee is a uint64. The reference deliberately exercises values beyond Firo's monetary limit for arithmetic boundary coverage.

Three policy keys under the ordinary set-I generator each use 16 binary polynomials. The verifier enforces coefficientwise linear relations against the two selected public keys. A binary selector sum of two proves knowledge of two preimages under the custom relation. A policy binding to owned funded notes and a distributed prover are both required for actual wallet use. The full witness is 166 degree-64 polynomials. The statement consists of a four-byte format marker, 32-byte context, eight-byte fee, four 128-byte commitments and three 256-byte public keys (1,324 bytes). Context is bound by the native Fiat–Shamir transcript. This does not imply anonymity of the signer subset or asset labels under malicious-key or related-payment games; a formal security reduction and parameter estimates are open.

## Reproduce

Use the build flags in [the workflow](../../.github/workflows/joint-asset-lab.yml), a reviewed BLOOM source checkout, and Linux with GCC. The library target is `sparkpq_joint_asset_lab_tool`. Example from the repository top:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DSPARKPQ_BUILD_NATIVE_BLOOM=ON -DSPARKPQ_BUILD_DURABLE_STATE=OFF -DSPARKPQ_BLOOM_SOURCE_DIR="$PWD/bloom-lrs"
cmake --build build --target sparkpq_joint_asset_lab_tool --parallel 2
build/experiments/native_bloom/sparkpq_joint_asset_lab_tool joint-public v1
```

The resulting directory contains only public statements/proofs. The program tests all three possible signer pairs, two-asset transfer, zero change, and an exact sum exceeding 64 bits. Tests also reject changed context/fee, truncation, insufficient signers and an incorrect per-asset balance preserving total amount. The last two are internal verifier regression tests. No secret material is serialized.

The newer packed engine at 8c5885de51ee6616772f61934f8b07ee5652a56e can build the same relation with the hinted codec using `bash docs/joint-asset-lab/reproduce-hinted.sh /path/to/packed-checkout /path/to/bloom-lrs fresh-hinted-results v1`. It is a separate wire format and backend. The Firo regtest RPC accepts the earlier native format.

## Measured results

Three samples per profile on Linux x86-64, Intel Xeon Platinum 8573C, GCC 14.2, Release. Times include fresh public parameters and statement creation on the prover side, and reconstruction of public parameters and the repeated ring on the verifier side. RPC times also include process startup for CLI calls and hex/JSON handling. The native and hinted trials use separate independently randomized witnesses.

| Mode | Median proof | Statement | Median prove | Median verify |
| --- | ---: | ---: | ---: | ---: |
| Native | 39,150 B | 1,324 B | 310.743 ms | 244.799 ms |
| Hinted | 35,587 B | 1,324 B | 201.721 ms | 133.030 ms |
| Firo RPC (native) | 39,150 B | 1,324 B | — | 291.474 ms |

Data: [native](native.csv), [hinted](hinted.csv), [RPC](rpc.csv). The RPC accepted all three valid cases and rejected 12 changed-data cases. Hinted encoding saved 3,563 B in median proof bytes (9.1%). It would exceed the 20 KiB target even before binding payment membership and tags. The earlier packed payment experiment had 32,613 B proof-plus-tag at 2^24 positions with 64 funded notes, but covers one input and one output and the asset/threshold extension was absent. [Earlier benchmark](https://github.com/insomp/libsparkpq/blob/11be26508cae67e5f41c6ff3b7d76fb395891827/experiments/native_bloom/packed_offline_two/size_bench/measurements/2p24/README.md).

## Research gates

The next joint opening must bind each input's membership, amount, asset ID, one-time tag and actual authorization to the same hidden index. A common global pool should include every supported asset under one canonical record schema. Asset issuance, burn, redemption and unique serials need their own conservation and supply rules. The two fixed classes are an arithmetic control. Distributed key generation, malicious-party-resistant proving and viewing-key separation are unresolved. The proof requires its own extraction, zero-knowledge and soundness analysis and 128-bit PQ estimation. No activation or real-funds operation follows from the measurements.

References: [Lelantus Spark](https://eprint.iacr.org/2021/1173), [Spats](https://eprint.iacr.org/2022/288), [Threshold Raccoon](https://eprint.iacr.org/2024/184), [BLOOM](https://eprint.iacr.org/2022/1307).

[IEEE-format discussion paper](sparkpq-joint-assets.pdf) · [LaTeX source](sparkpq-joint-assets.tex)
