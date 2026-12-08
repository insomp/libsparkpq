# Diversified two-of-three shielded payments

The v6 regtest suite transfers native FIRO, test USDC and test USDT in a single payment. The proof opens three hidden notes and four encrypted outputs. Two separately launched signers approve the same intent. The verifier checks a separate integer balance for each asset and charges the public fee to native FIRO. Amounts are selectable in units of 0.000001 for either regtest token. Native FIRO uses eight decimal places.

[Research paper](paper.pdf) · [Editable LaTeX](paper.tex) · [Full-scale measurements](scale.md) · [Wallet and wire details](wallet.md)

## What changed

- The wallet derives an eight-polynomial binary nullifier key in its own secret-key domain. The value of a nullifier depends on the hidden key and a public, coefficient-uniform SHAKE256 hash of the two-row owner key and both commitment rows. It uses bucket width 1,558 with 43 canonical digits. Sixty-four six-bit coordinates take 48 bytes.
- Indexed addresses share one Kyber scanning secret and diversify the public encryption key, ownership image and all three signer-role images. One incoming view key can recover payments across the indices in its issued-address snapshot. The full view key can also compute each recovered note’s nullifier. Re-export a viewing key after issuing an address to include that index. The diversified K-PKE is a research construction.
- The ownership image and both rows of the 256-byte value commitment bind the same 16 binary blinding polynomials. The committed note includes a hidden single asset selector and a 64-bit amount. The value argument checks both rows of each refreshed input and each encrypted output.
- One frame carries three input-membership proofs and the value and device responses to a common challenge. The prior v5 format uses a separate consensus carrier. Each has its own version and immutable parser.

The issuer supplies the positive integer amounts for the three public funding notes in atomic units. Both validators check each typed commitment against the declared amount. The 1 FIRO, 100 test USDC and 80 test USDT amounts in the historical measurements were required by the original funding format. Existing histories keep their original balances and can use the same shielded transfer proof. The two-node test covers offline receipts to two indexed addresses, a return payment to the original recipient, an alternative signer pair spending already-consumed notes at the live root, per-asset controls and a reorganization. The capacity of an on-chain carrier is 63 historical notes.

## Reproduce

Use the native release build from the [research workflow](../../.github/workflows/funded-threshold.yml). It checks the pinned BLOOM inputs and builds the wallet with OpenSSL. From the library checkout with a configured build directory:

```sh
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
python3 experiments/native_bloom/shielded_scale_v6_bench.py \
  --bin-dir build/experiments/native_bloom \
  --population 16777216 --result v6-2p24-trial.json
```

Supply a fresh output filename for each independent trial. The harness generates three wallet-issued notes, fills the population with deterministic synthetic records and checks the signed frame in a fresh process. It reports proof body bytes, payment frame bytes, field sizes and timing boundaries. The byte budget is 20,480 bytes for the proof alone. The whole-node test in FiroPQ records complete Firo transaction sizes separately.

## Security scope

The funded tests exercise verification and chain accounting on isolated regtest. The threshold extension, diversified address privacy, two-row typed commitments, field-message proof and malicious-signer model need a complete security analysis. At depth seven the prototype modulus is 4,294,564,873 while the supplied manuscript's sufficient Q1 bound for the projected membership vector requires at least 22,743,204,015. [Parameter check](range-conditions.csv)
