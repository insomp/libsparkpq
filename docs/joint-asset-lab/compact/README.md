# Compact witnesses for the two-asset 2-of-3 experiment

The verifier accepts the original JAL version 1 and the compact JAL version 2. Four independently blinded notes, two 64-bit assets, the public fee, three distinct public keys and the 1,324-byte public statement payload have the same meaning. Version 2 uses a separate statement marker and parameter domain. A single fixture process holds the selected secret keys. The repeated 64-column ring supplies an opening check and contains no distinct funded notes.

[IEEE-format paper](compact-joint.pdf) · [LaTeX source](compact-joint.tex)

## What changed

For each note, let `w0` and `w1` be the Hamming weights of the two binary amount vectors and `a` its binary asset label. Enforce `w0 + u0 = 64*(1-a)` and `w1 + u1 = 64*a` with seven-bit nonnegative slack. The inactive side must have weight zero. Every active 64-bit vector admits the slack 64 minus its weight. The residuals are strictly smaller in magnitude than the field modulus 65,437. This replaces 512 per-bit gate rows with eight rows. All four label-padding rows and the original sixteen exact balance rows remain.

A one-hot triple names the omitted key. Two canonical key slots must open the two distinct remaining public keys in roster order. This drops a third 16-polynomial key block and 128 public-key coefficient equations. Distinctness and nonzero checks on the public roster precede verification. Unused coefficients of the previous carry block hold the selector. All 96 independent binary note blinders remain. The witness falls from 166 to 142 degree-64 polynomials. The first response has 143 instead of 167 polynomials, including the proof's sign polynomial. The second response dimension is unchanged.

## Measured results

Linux x86-64, AMD EPYC 9V74, GCC 14.2, C++20, Release (-O3 -DNDEBUG, -ffp-contract=off for BLOOM), Boost.Multiprecision 1.89.0. Nine fresh proofs per cell, three per legal signer pair, four profiles executed serially on the same host. Each version uses independent fresh randomness and inputs. These timings include key and parameter generation on the prover and public parameter/ring reconstruction on the verifier. Wall-clock latency varies with rejection sampling and host load. Size excludes the separate 1,324-byte statement. There is no spend tag in this component.

| Backend | Version | Proof bytes (median, range) | Median prove ms | Median verify ms | Median combined response bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| Native | 1 | 39,151 (39,123–39,172) | 212.195 | 91.340 | 29,519.250 |
| Native | 2 | 35,636 (35,622–35,663) | 121.984 | 77.755 | 26,007.625 |
| Hinted | 1 | 35,606 (35,600–35,627) | 172.071 | 101.130 | 26,512 |
| Hinted | 2 | 32,376 (32,355–32,404) | 100.175 | 81.958 | 23,282 |

Native response fields count exact bits divided by eight. The field reporting script accounts for the complete proof through the final padding bit. In the hinted profile the median first response went from 21,571 B to 18,337 B. The second response medians were 4,946 B and 4,945 B. Combined medians are calculated per proof. Commitment, key and balance equations preserve the projected relation on public notes and keys. The argument does not establish concrete security for the changed proof parameters.

[Native v1](native-v1.csv) · [Native v2](native-v2.csv) · [Hinted v1](hinted-v1.csv) · [Hinted v2](hinted-v2.csv). The adjacent *-fields.csv files record the bit counts for every proof.

## Reproduce

Use the Linux build in the [parent lab](../README.md), including the reviewed BLOOM checkout. For nine native samples of each version, start in the repository root with fresh output paths.

```bash
tool=build/experiments/native_bloom/sparkpq_joint_asset_lab_tool
"$tool" native-v1 v1 3 > native-v1.csv
"$tool" native-v2 v2 3 > native-v2.csv
python3 docs/joint-asset-lab/compact/field_sizes.py native native-v2
```

For the two hinted runs, the packed checkout must be at 8c5885de51ee6616772f61934f8b07ee5652a56e. Each invocation builds the external pinned proof engine and emits fresh public fixtures and CSV.

```bash
git worktree add --detach ../sparkpq-packed 8c5885de51ee6616772f61934f8b07ee5652a56e
for v in v1 v2; do
  bash docs/joint-asset-lab/reproduce-hinted.sh ../sparkpq-packed "$PWD/bloom-lrs" "hinted-$v" "$v" 3
  python3 docs/joint-asset-lab/compact/field_sizes.py hinted "hinted-$v/fixtures"
done
```

The native RPC instructions are in [FiroPQ](https://github.com/insomp/firopq/blob/research/joint-assets-threshold/docs/JOINT_LAB_RPC.md). Controls cover reuse of one signer's witness, a different subset, a wrong selector count, a cross-asset substitution with unchanged overall value and a matched inactive-asset bit on both sides. Public transcript controls cover changed version, commitment, fee, context and truncation. A separate replay with the unmodified library at 3261c041 verified interoperability in both directions for v1 and rejection of v2 by the old verifier.

## Payment interpretation

The three public roster keys are visible in each statement. Reusing those keys across payments would reveal a common policy even if the signing subset remains private. A payment implementation must bind the policy to the owned input and hide it or prove an unlinkable one-time representation.

The best median exceeds 20,480 bytes by 11,896 bytes. The two response vectors alone exceed that limit by 2,802 bytes. The 8 GiB packed-ring payment benchmark at 2^24 is separate from this experiment. This component does not establish same-index funded membership, private receipt and spend by a reusable offline recipient, per-note uniqueness of a spend tag, or a distributed proving protocol in which key holders retain their shares. Combining the isolated measurements would not give a valid joint-payment benchmark.

### Rerun alongside the funded two-signer experiment

With the funded JFS2 changes present, all 36 standalone two-asset proofs verified over four profiles and the signer pairs AB, AC and BC. Nine fresh proofs per profile gave median sizes of 39,152 B for native v1, 35,647 B for native v2, 35,613 B for hinted v1 and 32,368 B for hinted v2. Each requires a separate 1,324-byte public statement. The cases included a zero-change output, a balanced sum exceeding 64 bits, and rejection of swapped asset amounts that preserved the total. The hinted runs used the pinned external engine in the reproduction instructions. [Nine-sample measurements by profile](packed-joint-regression/summary.csv) · [All 36 samples](packed-joint-regression) · [Funded FIRO benchmark](../../packed-joint/paper-optimization.md)

## Replay frozen public vectors

[Public vectors](public-vectors.zip) contains the first measured proof and statement from each profile and a SHA-256 manifest. No secret keys, openings or proving randomness are included. From the directory containing the archive:

```bash
unzip public-vectors.zip -d public-vectors
(cd public-vectors && sha256sum -c SHA256SUMS)
python3 field_sizes.py hinted public-vectors/hinted-v2
```

With a running isolated regtest daemon as in the Firo manual, the following verifies the compact native vector. Use the same datadir and RPC port as your daemon.

```bash
python3 -c 'from pathlib import Path; p=Path("public-vectors/native-v2"); print((p/"statement-0.bin").read_bytes().hex()); print((p/"proof-0.bin").read_bytes().hex())' |
  build/core/bin/firo-cli -regtest -datadir="$DATA" -rpcport=28882 -stdin pqverifyjointlab
```
