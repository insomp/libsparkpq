# Shielded v6 three-asset transfer at 2²⁴ distinct note headers

Three independently generated transactions included native FIRO, test USDC and test USDT. All three public verifiers accepted. The median proof body measured **282,288 bytes (275.67 KiB)**, exceeding the 20,480-byte target by **261,808 bytes**. The median shielded payment frame measured **293,536 bytes**. These observations cover the three-input, four-output `S3T2` wallet frame.

| Trial | Proof body (B) | Shielded frame (B) | Cold sign (s) | Cold verify (s) | Prepared verify (s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 282,299 | 293,547 | 132.451 | 110.997 | 86.300 |
| 2 | 282,277 | 293,525 | 231.092 | 115.002 | 88.221 |
| 3 | 282,288 | 293,536 | 328.633 | 131.705 | 103.320 |

The proof body sums three hidden-membership proofs, a 32-byte common challenge, one value response covering all three assets and two device responses. Each of the three input tags occupies 48 bytes in the public frame. Public input fields, tags, the two session keys, four encrypted output notes and length prefixes add 11,248 bytes in this suite. The [per-trial table](scale.csv) provides all seven proof components. The [original results](scale-trials) preserve CPU times, peak memory, typed frame lengths and the SHA-256 of each public frame.

## Population and measurement

Three wallet-issued notes form the real prefix of a public, structured test population of 16,777,216 distinct note headers. The remaining 16,777,213 headers are deterministic and have no on-chain deposits. Each synthetic record has a spending key, a separate nullifier key, a diversifier and a shared binary blinding vector that opens the one-time public key and both typed commitment rows. For efficiency, the three bytes of the record index select disjoint chunks of those witnesses. The low index byte chooses among 256 public role policies.

Each process hashes the complete ordered list of public headers and checks uniqueness using four-coefficient prefixes for both the public keys and the two-row commitments. Eight role bands encode six ordered signer pairs, repeating the first two to fill the power-of-eight matrix. This gives 134,217,728 matrix columns. The structured first fold reuses the linear parts of the public keys and commitments. For every synthetic header it evaluates the specified SHAKE256 rejection sampler over the actual key and both commitment rows, calculating eight full-field polynomials. Each of the eight challenge projections uses all 512 factor coefficients. Materializing the full matrix would require 256 GiB of coefficient storage. Storing all eight full-field factors for every header would require 16 GiB. The measured implementation streams these factors and materializes the 2 GiB first-fold result.

The 512-note equivalence test compares the full dense and streamed first-fold output, reconstructs selected synthetic witnesses, produces identical proof bytes with fixed randomness and checks the streamed proof in the dense public verifier. Changing an unselected second commitment row invalidates the proof. A separate [512-note wallet smoke trial](scale-trials/smoke-512.json) exercises the same wallet workflow at smaller scale.

Each large trial generated a fresh wallet, independent signer keys, three input notes and four output notes. The verifier ran in a fresh process after the harness removed all temporary signing state. The public ledger and signed frame were the only files supplied to the verifier. The cold timings include construction of the header population. Prepared timings refer to proof work after that setup and still include full per-header SHAKE expansion during the first fold. Across the three trials, prepared proving, including the three memberships and joint response, took 205.868 s at the median. Median cold sign and verify times were 231.092 and 115.002 s. Median verification of the proof after setup was 88.221 s. Maximum observed signing or verifying child-process RSS was 2,400,004 KiB.

The release tools came from [library commit d939673](https://github.com/insomp/libsparkpq/tree/d93967372d428f95a518c41f10cc707726cda0c3). An [earlier full-population observation](scale-trials/pre-freeze-2p24.json) used the preceding local build and is excluded from the three-trial statistics. The release build ran on an AMD EPYC 9V74 with GCC 14.2.0 and OpenSSL 3.5.9. Population hashing and first folds used up to four worker threads. The scale trials ran sequentially on a shared host and other workloads were not pinned or excluded. Wall and CPU process times and Linux maximum RSS are separate fields. The prover's joint timing includes its observed rejection-sampling attempts. The header count measures this fixture's membership capacity.

The SHA-256 of each executable identifies the two measured builds.

| Build | Wallet tool SHA-256 | Transfer tool SHA-256 |
| --- | --- | --- |
| Frozen release | `ad6c6fca074771ab0b0cee5f0a96a40c9e36791c7e445434ee9fbefd47863fc9` | `5c96c012f504e9e77d081c8e8a54584d4101da45fff36cbce1c755a192f2fa81` |
| Earlier local observation | `5fdaa454134e0b5965a8fdea5696a0570ec5816e4898f0f4c01277dcdbbc16e9` | `c1e03e39382a2e6a3e66867fa8e6fa8bc27bf8e16d1cb711ba5e18f37bd15bac` |

## Final wallet release check

One additional fresh-process transfer exercised the wallet update that records issued diversified addresses. At the same 16,777,216-header population its proof measured **282,290 bytes**, exceeding 20 KiB by **261,810 bytes**. The complete shielded frame was **293,538 bytes**. Cold proving and verification took 113.131 and 127.045 s. Verification after rebuilding the public population took 98.574 s. The signer and verifier reached 2,398,672 and 2,399,900 KiB peak RSS. This standalone release check is additional to the three-trial cohort above. [Full observation](scale-trials/final-wallet-2p24.json) · [Wallet source](https://github.com/insomp/libsparkpq/tree/00fca205e534bafa2fc96429fac014c0724c6ef0)

The wallet executable SHA-256 was `b1b69d2cc0f750d8a4e6d66510c2f1d5e03021dcbd0dfbfa64db510ef7a8ad66` and the transfer executable SHA-256 was `429c4e43a3ce47627b8b25464cb33d7f556f5bdd47dd7bf39a5fefd1ec019f30`.

## Variable-denomination transfer

An additional independent trial issued 1.23456789 native FIRO, 123.456789 test USDC and 7.000013 test USDT. The two-signer payment paid a 0.01 FIRO fee. The recipient recovered 1.22456789 FIRO and 7.000013 test USDT at its initial address and 123.456788 test USDC at diversified address 7. The sender recovered 0.000001 test USDC in change. The harness checked the recovered encrypted notes against the exact records in the signed frame.

For each input, the public issuance verifier accepted its declared asset and quantity against both commitment rows and rejected the same note with its quantity incremented by one atom. Three wallet-issued notes and 16,777,213 deterministic headers formed the scale population. The separate two-node regtest exercises this amount vector in chain state.

| Population | Proof body (B) | Shielded frame (B) | Proof excess over 20 KiB (B) | Cold sign (s) | Cold verify (s) | Prepared verify (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 16,777,216 | 282,285 | 293,533 | 261,805 | 147.669 | 114.705 | 89.538 |

A fresh public process rebuilt and authenticated all the headers, then verified the frame. The peak RSS was 2,397,652 KiB for signing and 2,399,988 KiB for verification. Both the prepared and cold verification timings include first-fold hash-to-field work. The cold measurement also includes construction of the population. This single observation has its own sample count. The historical three-trial series above retains its original issuance amounts and measurements. The measured wallet and transfer tools used [library source ef80490](https://github.com/insomp/libsparkpq/tree/ef8049057a91af243dcd6a16ee65d738edea8fdd). The raw records provide the full per-field byte breakdown, SHA-256 of the signed frame, binary fingerprints, exact recovered amounts and issuance rejection outcomes. [Full-scale record](scale-trials/variable-funding-2p24.json) · [512-header smoke check](scale-trials/variable-funding-512.json)

To reproduce this point, run the harness with the updated wallet and transfer tools.

```sh
python3 experiments/native_bloom/shielded_scale_v6_bench.py --bin-dir "$BIN" --population 16777216 \
  --funding-atoms 123456789 123456789 7000013 --native-fee-atoms 1000000 \
  --usdc-change-atoms 1 --result variable-funding-2p24.json
```

## Reproducing a trial

Build the v6 wallet, transfer and scale-test targets following the [research workflow](../../.github/workflows/funded-threshold.yml). Set `BIN` to the directory containing these executables and run from the library repository root.

```sh
"$BIN/sparkpq_shielded_scale_v6_tests"
python3 experiments/native_bloom/shielded_scale_v6_bench.py --bin-dir "$BIN" --population 16777216 --result trial-1.json
```

Use a new result path for each independent trial.
