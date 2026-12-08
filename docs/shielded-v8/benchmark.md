# Single-asset 2-of-3 payment benchmarks

Each full-scale trial signed and verified one input and two outputs against 16,777,216 distinct headers. One header came from a newly issued wallet note. The benchmark generated 16,777,215 deterministic cover headers and bound their ordered digest into the transaction intent. Each header has six ordered signer pairs and two padding positions, giving 134,217,728 membership columns. The public fee and both output notes use the input asset.

## Payments

| Asset | Input | Recipient | Sender change | Fee | Signers |
|---|---:|---:|---:|---:|---|
| FIRO | 1.23456789 | 1.20000037 | 0.02456752 | 0.01000000 | A + B |
| test USDC | 234.567891 | 234.567000 | 0.000574 | 0.000317 | A + C |
| test USDT | 7.000013 | 6.123456 | 0.876210 | 0.000347 | B + C |

Two independent signer processes approved each spend. The recipient published diversified address index 7 before the sender created the payment. After signing, the test recovered the recipient output and the sender’s change using their respective wallets. It then deleted both wallets, device directories, drafts and openings before launching the independent verifier. Each scenario fixes amounts and signer slots. Keys and proof randomness are freshly generated.

## Full-scale results

| Asset | Proof body, B | Serialized proof, B | Over 20 KiB, B | Payment frame, B | Prove, s | Verify, s | Joint attempts |
|---|---:|---:|---:|---:|---:|---:|---:|
| FIRO | 137,442 | 137,458 | 116,978 | 143,181 | 266.67 | 55.96 | 8 |
| test USDC | 137,464 | 137,480 | 117,000 | 143,203 | 318.90 | 61.61 | 10 |
| test USDT | 137,486 | 137,502 | 117,022 | 143,225 | 306.51 | 56.80 | 9 |

The byte target is 20,480. Body bytes comprise the membership, balance and two device responses plus the common challenge. The serialized proof includes four additional 4-byte length prefixes. The payment frame also includes 5,723 public bytes covering the suite identifier, fee asset and amount, nullifier, refreshed commitment, authorization keys and two encrypted notes. The two-node Firo regtest measured complete transaction serialization and confirmed the miner’s fee receipt. [Regtest results](https://github.com/insomp/firopq/blob/81bffecac4d8e6443deb8e4da69315d39c49cc58/docs/shielded-v8/one-input-regtest.json)

| Asset | Draft, s | Verify after population setup, s | Signing peak, GiB | Verifying peak, GiB | Signing first passes | Verification first passes |
|---|---:|---:|---:|---:|---:|---:|
| FIRO | 28.56 | 29.46 | 2.30 | 2.29 | 8 | 1 |
| test USDC | 25.56 | 34.30 | 2.30 | 2.29 | 10 | 1 |
| test USDT | 29.43 | 32.04 | 2.30 | 2.29 | 9 | 1 |

Local sequential trials used AMD EPYC 9V74 80-Core Processor on x86_64 Linux 6.18.64 with four population worker threads. Each asset uses the same proof layout. The table records one observation per asset, with fresh proof randomness and different retry counts. Proving includes creation of the population, signer processes and all retries. Verification includes reconstructing the population in a fresh process. RSS is the Linux wait4 process high-water measurement. The proof uses the experimental parameters and security assumptions of this research branch.

Across the three full proofs, membership responses occupied 65,900–65,934 bytes, the per-asset balance response occupied 23,493–23,512 bytes, and the two signer responses together occupied 48,008–48,020 bytes. Each of these three components individually exceeded the entire 20 KiB target.

## Trial records

| Asset | 512-header smoke trial | Full trial |
|---|---|---|
| FIRO | [FIRO-512.json](FIRO-512.json) | [FIRO-2p24.json](FIRO-2p24.json) |
| test USDC | [USDC-512.json](USDC-512.json) | [USDC-2p24.json](USDC-2p24.json) |
| test USDT | [USDT-512.json](USDT-512.json) | [USDT-2p24.json](USDT-2p24.json) |

## GitHub-hosted repeats

Each asset ran in a separate Ubuntu GitHub Actions job. These are independent samples with fresh wallet keys and proofs. Wall times include all retries and are specific to the reported machines. [Workflow run 48063226993](https://github.com/insomp/libsparkpq/actions/runs/48063226993)

| Asset | Serialized proof, B | Payment frame, B | Prove, s | Verify, s | Joint attempts | Raw record |
|---|---:|---:|---:|---:|---:|---|
| FIRO | 137,452 | 143,175 | 342.03 | 79.89 | 7 | [FIRO-2p24.json](hosted/FIRO-2p24.json) |
| test USDC | 137,475 | 143,198 | 1,614.73 | 61.83 | 47 | [USDC-2p24.json](hosted/USDC-2p24.json) |
| test USDT | 137,467 | 143,190 | 1,566.76 | 79.52 | 35 | [USDT-2p24.json](hosted/USDT-2p24.json) |

## Reproduce

The measured implementation is pinned at [a78671d](https://github.com/insomp/libsparkpq/tree/a78671dfda83ed3240095f54f41c1c74bfb90585). Configure the native release build with the same dependencies as its hosted one-input workflow, then run each payment. The output directory must exist and each JSON path must be new. To repeat the smoke trials, supply 512 as the population. The full-scale CI matrix uses a separate Ubuntu job per asset and uploads each raw trial.

```sh
for asset in FIRO USDC USDT; do
  python3 experiments/native_bloom/shielded_scale_v8_bench.py \
    --bin-dir build/experiments/native_bloom --population 16777216 \
    --asset "$asset" --result "$asset-2p24.json"
done
```
