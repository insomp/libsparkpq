# Measuring compact packed offline spend proofs

From the parent experiment directory, run:

```sh
bash reproduce.sh new-public-results 0 --size-bench
FOLD_THREADS=4 bash reproduce.sh new-full-size-results 6 --size-bench
```

The first command tests 64 funded native wallet outputs. The second uses 16,777,216 resident positions, consisting of the 64 funded outputs and deterministic synthetic entries. Use a 64-bit Linux machine with sufficient RAM (11 GiB available for the full run), Git, curl, patch, CMake, C++20, Boost, OpenSSL headers and Python 3. The parent script authenticates and builds its native and packed-source dependencies at pinned revisions.

The experiment creates two payments to one offline wallet and tests both spend orders against the same anchor. The original and reduced relations receive the same native receipts, fee, outgoing payees and tags. Each proof uses freshly sampled private proving randomness. A change to the rounding relation changes the signed statement. A representation change encodes a proof already produced for that relation. Every reported wire length includes the 64-byte tag, mandatory marker and all remaining proof fields. The encrypted outgoing wallet envelope is separate.

The results directory contains public evidence. The script removes wallet secrets, positions, receiver opening data and payer-generation randomness from its temporary directory before public verification. All wallet outputs are created from disposable synthetic funds. The two counterfactual public histories are both present for conformance testing.

* `comparison.csv` gives each matched spend's baseline size, relation-specific legacy encoding, shorter transport encoding and size after public reconstruction where measured. It also gives proving and public verification timing. Each byte count is per individual spend.
* `hashes.csv` identifies the canonical proof frames, compact frames, and reconstructed originals. The short representation must preserve the tag and recover the canonical bytes exactly.
* `frames/` contains signed public proof frames in the tested formats. `fixture/` contains the public data needed to reproduce verification and funding checks.

The timings compare the tested implementation paths on one host. A four-proof sample cannot establish tail latency. The new representation uses the public verification computation to recover an omitted commitment polynomial. The reduced relation uses fewer witness polynomials to enforce exact rounding constraints. Formal security of the underlying experimental payment proof is a separate research question.

## Measured results

The full-scale measurements include complete proof and tag sizes, response byte counts, and verifier timing for each spend. The response diagnostic recodes the same signed coefficients. The commitment experiment signs fresh proofs for each rounding depth and reports the effect on the permitted opening error.

[Full-scale results](measurements/2p24/README.md) · [Commitment rounding experiment](hint_ablation/README.md) · [Response encoding experiment](response_entropy/README.md)

[Research brief, Spark operation matrix and two-input balance experiment](protocol_research/README.md)
