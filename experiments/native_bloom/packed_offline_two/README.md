# Offline receipts in the resident, packed-input rank-8 Module-LWR experiment

This research driver uses the packed construction to prove spends of actual reusable-address wallet receipts. One test uses 64 independently funded native mint outputs. A second mode retains those 64 outputs and adds public synthetic members to measure cost up to 16,777,216 slots.

## Storage and verifier

The former explicit rank-eight layout stored three coin rows and eight module-input rows. Each row contains 64 coefficients represented by two bytes, for 1,408 bytes per member. The binary-input construction packs the eight binary polynomials into one extra row. Four rows take 512 bytes per member, exactly 8 GiB at 2²⁴. The 14 GiB saving is 63.64% of the earlier 22 GiB. The change also changes the module-input distribution and the proof statement.

Admission computes the SHAKE128-derived bits once. Proving and verification read an owning vector and a prepared digest. Cryptographic transcript hashing continues. The funding evidence and serialized proofs can be saved for independent replay. Each verifier process prepares its in-memory ring once before verifying four proofs.

The original hosted run at 2²⁴ used 8,589,934,592 raw ring bytes and peaked at 8,715,204 KiB (8.31 GiB) process RSS. It accepted a 33,998-byte encoded proof plus 64-byte tag. Proving took 1.137 s and verification took 1.132 s plus 1.69 ms to decode. Building and hashing the ring took 104.937 s and 22.206 s. The run used the original synthetic signing fixture. This directory contains its measured CSV and resource log. [Original Actions job](https://github.com/insomp/libsparkpq/actions/runs/47878299958/job/146835850572)

A new resident check at 2²¹ used 1 GiB for the raw ring. The instrumented verifier accepted the same proof three times, performing zero per-coin SHAKE expansions, zero disk-read bytes and zero major page faults in each verification. All pages covering the allocation were resident. This counter covers ring expansion and the specified SHAKE constructor overload. See residency/README.md and measurements/resident-shake-counters.log for details.

## Offline payment test

Two independent payer processes send the same amount to one published offline address. Sixty-two other funded outputs use the same mint procedure. The two payers retain all their randomness and regenerate their original authenticated mint transactions byte for byte. The recovered recipient holds two independent coin openings. Each input of 12,345,678 test units pays 12,344,678 to a new private output and pays a fee of 1,000. The test exercises both spending orders with slot-specific destinations, producing four independently randomized proofs. The two payees recover their outputs and the witness material for spending them.

A separate verifier receives the public funding checkpoint, public suite and matrices, covered coin headers, complete output envelopes and proof frames. Public native replay verifies the 64 mint proofs, reconstructs the covered headers and authenticates the initial state against the test funding records. The packed verifier checks membership, value, tag and the signed destination envelope. An in-memory spent-tag set accepts one spend of each coin and rejects each fresh authorization for a previously spent coin. No input index or wallet opening is required in this verifier. The fixed funding context and post-spend spent set constitute the benchmark ledger rules.

In the recorded 64-member run the proof and tag occupied 30,952–30,977 bytes and four public decode-and-verify operations took 52–87 ms. Measurements include four proofs across two counterfactual histories. Eleven externally altered records and ring encodings were rejected. Separate witness-free runs rechecked the native funding and both histories. See measurements/public-checks.json and NOTES.md for inputs and checks.

## Full-scale offline-payment result

All four offline spend proofs passed at 16,777,216 positions. The ring occupied 8,589,934,592 raw bytes in RAM. Of these positions, 64 came from verified native mints and 16,777,152 were generated for benchmarking. The payees recovered their spending witnesses and four fresh repeat authorizations were rejected.

| Metric | Median across four spends | Observed range | Target |
|---|---:|---:|---:|
| Encoded proof plus public tag | 34,039 B | 34,027–34,058 B | ≤20,480 B |
| Prove and pack | 3.497 s | 1.752–3.587 s | ≤10 s |
| Decode and verify on prepared ring | 1.683 s | 1.643–1.709 s | ≤0.200 s |
| Raw resident ring | 8 GiB | 8 GiB | ≤8 GiB |

Times exclude ring generation and digest preparation. The full-size payment run reported raw ring bytes. The separate 8.31 GiB RSS measurement above belongs to the original signing fixture. The 64-byte tag is included in the proof payload. The 1,701-byte output envelope is additional. Four spend proofs measure this fixture and host, without establishing a tail-latency guarantee or privacy advantage. [Full-size payment job](https://github.com/insomp/libsparkpq/actions/runs/47914849931/job/146961827795) · [Per-proof measurements](measurements/summary.csv)

## Reproduction

Use Linux, Git, curl, patch, CMake, a C++20 compiler, Boost and OpenSSL development packages, and Python 3. The helper builds two pinned revisions, verifies dependency checksums and generates fresh private wallets in its temporary directory. Its result directory must be new. It retains only public fixtures, proofs and logs. For the 16,777,216-slot run, allow at least 11 GiB of available RAM. The peak includes the raw 8 GiB ring plus proof and verifier allocations.

```sh
bash reproduce.sh ./results-64
FOLD_THREADS=4 bash reproduce.sh ./results-2p24 6
```

The optional recursion level k selects 64 × 8ᵏ slots. At k > 0 only 64 slots correspond to authenticated native mints. The synthetic slots have public, reproducible construction and positions. They exercise the full verifier workload and do not establish an effective anonymity set of that size. The source script keeps the ring in RAM for all levels.

The two-note test establishes functional spending and double-spend detection in this payment profile. Payer-to-spend unlinkability for the packed rounded tag with known payer randomness and correlated public ownership information is an open question. PRIVACY.md specifies the game and the missing argument. This experiment uses one private output and treats initial funding as authorized research credits. A 20 KiB proof, 200 ms verification at full size and 128-bit post-quantum privacy remain research targets. The packed construction is being evaluated independently of protocol adoption.
