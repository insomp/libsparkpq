# Local two-receipt threshold benchmark

Three independent trials used three different sets of keys. Each trial funded two note records of 1 FIRO sent by separate payer processes to the same offline address. Each signer ran in a separate process and opened only its own signing seed. Before signing, each process checked its device-local approved context and recomputed the canonical digest from the public ring, exit, fee, input tag, and both fresh verification keys. The three signer programs ran under the same operating-system account for this experiment. The device directories and process separation model an honest operator and do not provide hardware or account-level isolation.

| Operation | Trials | Median encoded bytes | Median prove or pay | Median full verification |
| --- | ---: | ---: | ---: | ---: |
| Create a payment to the offline address | 6 | 2,569 | 1.915 ms | — |
| AB, first receipt | 3 | 729,310 | 4.450 s | 1.580 s |
| AC, fresh attempt on first receipt | 3 | 729,254 | 2.245 s | 1.515 s |
| BC, second receipt after tracking-key recovery | 3 | 729,323 | 3.369 s | 1.507 s |
| Accepted spends (AB and BC) | 6 | 729,315 | 4.004 s | 1.529 s |
| All complete proof packages | 9 | 729,304 | 3.557 s | 1.515 s |

Each AC retry used the updated state root and carrier identifier, a fresh exit, two newly masked keys and newly issued approvals. All nine complete packages passed the native public verifier. Each AC tag matched its preceding AB tag and failed the benchmark ledger's duplicate-tag check while the balance could still cover a payment. Each BC spend had a different tag and passed. The test removed the coordinator's tracking seed before BC, checked rejection of an unapproved recovery and a repeated role, then restored the tracking seed from two explicitly released tracking backups. Both signing keys remained device-local.

Additional controls rejected an operator's wrong expected fee, a missing approval, the same approval in both positions, two identical authorization keys, an altered previous root and an altered exit script. Tag equality, branch disposition and measured byte counts are recorded for each operation in [local-spends.csv](local-spends.csv) and [local-payments.csv](local-payments.csv).

The median membership proof was 679,998 bytes. The wire also includes two independent native authorization proofs, a 32-byte packed tag, a 128-byte refreshed commitment, two 256-byte randomized approval keys, and framing. The wire range was 729,186–729,388 bytes. It excludes the host transaction and serialized previous pool state. The two actual note records expand to six ordered signer pairs per note and pad to 64 proof columns. They represent two possible funded notes. A separate [two-node Firo regtest](https://github.com/insomp/firopq/tree/8c412c331c6dfcc551c545c182544b0aae005bbe/docs/threshold-funded) confirmed both payouts and rejected AC's retry. The observer adopted BC's block after receiving the serialized block by RPC.

## Measurement conditions

The measurements use library revision [03abdb43](https://github.com/insomp/libsparkpq/commit/03abdb433f50df3fa3727547080a2ef91de8607f) and the reviewed signer command. The current command-line aliases all require explicit device approval of the expected context.

The local machine reported Linux x86-64, AMD EPYC 9V74, GCC 14.2.0, OpenSSL 3.5.9 with ML-KEM-768, and Boost.Multiprecision 1.89.0 for BLOOM. The native build used C++20, -O3, -DNDEBUG, -ffp-contract=off and pthreads. The scenarios and signers within each scenario ran serially. Each case used fresh wallet seeds, per-note masks and proof randomness. Small sample sizes and rejection sampling limit conclusions about upper latency.

The spend prover timer covers note recovery, fresh masks and keys, both device processes, membership proving and proof serialization. The device timer includes request serialization, child startup, independent transcript checks and both approvals. Verification includes decoding the spend and checking the complete proof with its public parameters and ring. The public ring/context are already available to the verifier. Timers exclude writing output files, user approval setup, backup recovery, negative tests, RPC, mining and disk synchronization. The payment timer covers note creation and wire serialization after loading the address and suite. CSV times are milliseconds.

To repeat one independently randomized scenario after building the threshold tool, run from the library repository with a fresh output directory:

```bash
python3 experiments/native_bloom/threshold_bench.py \
  --bin build/experiments/native_bloom/sparkpq_threshold_bench \
  --results threshold-results
```

The harness deletes temporary signer and tracking state after each run and writes the public CSVs and control summary into the output directory. The local admission model uses synthetic funding and carrier identifiers. The FiroPQ regtest exercises the same spend wire and verification code against host-funded deposits.
