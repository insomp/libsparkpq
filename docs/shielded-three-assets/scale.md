# Three-input shielded transfers at 2²⁴ note headers

All three independently verified proofs exceeded the 20 KiB target. The median was **270,112 bytes (263.78 KiB)**, or **249,632 bytes over target**. The median complete payment frame was **281,128 bytes (274.54 KiB)**.

| Independent transfer | Proof body (bytes) | Payment frame (bytes) | Cold sign (s) | Cold verify (s) |
|---|---:|---:|---:|---:|
| 1 | 270,070 | 281,086 | 49.070 | 63.484 |
| 2 | 270,127 | 281,143 | 61.664 | 50.468 |
| 3 | 270,112 | 281,128 | 53.852 | 53.218 |


The benchmark creates three encrypted wallet notes and spends them to four new encrypted outputs with a 0.01 FIRO fee. Two local device processes approve and contribute responses. A fresh process reconstructs the full header population and verifies each complete payment frame. The public sample data records byte counts and timings for each independent wallet and transfer. [Measurements](scale.csv) · [Build and run](README.md#reproduce)

## Population and proof

Each trial covers 16,777,216 distinct tracking keys and distinct typed commitments. Three entries come from wallet issuance, and 16,777,213 are synthetic benchmark entries. Each generated entry has a reproducible binary tracking secret and typed commitment opening. The generator combines three disjoint blocks of witness bits selected by the three bytes of its index. The 256 deterministic role policies derive from three public benchmark master seeds. These synthetic records have no on-chain funding or encrypted delivery history. The regtest carrier has a limit of 63 historical notes.

An ordered ledger digest commits to the fingerprint of every full membership header. The verifier independently derives the packed rank-eight tag factors for every tracking key and commitment, and checks uniqueness of all tracking keys and commitments using distinct four-coefficient prefixes. The BLOOM matrix has nine degree-64 rows and 134,217,728 columns at recursion depth seven. Six ordered two-of-three role choices appear in eight role-major bands, with the first two role choices used twice.

The first fold exploits the linearity of the synthetic tracking keys and commitments. It computes the per-note contributions from their three public constituent blocks, their role policy and their true SHAKE-derived packed factors. The recursive folds then operate on dense tables. At 512 records, a separate test constructs the entire standard matrix, compares every entry of its first fold, reproduces the exact proof bytes under fixed randomness and checks the standard verifier accepts the accelerated proof. Changing an unselected header invalidates it. The 16,777,216-record timings include this structured-cover speedup. A fully materialized matrix of the same dimensions requires 144 GiB for coefficients alone.

## Measurement

All three release-mode trials ran sequentially on an AMD EPYC 9V74 host with GCC 14.2, OpenSSL 3.5.9 and a four-worker budget during population hashing and large folds. Peak RSS is the operating system observation for the signing or verifying child process in KiB. Frame size includes the four encrypted output records, public transaction fields and length prefixes. The proof body sums the three membership proofs, one joint 32-byte Fiat–Shamir challenge, the value response and the two device responses. Each signing and verification process independently rebuilds the population. Signer membership and joint timings start after construction. The verifier's proof timer covers the joint proof and all three hidden memberships after construction. For trial 1 the phase breakdown comes from an additional fresh-process replay of the same public frame.

Median signing time was 53.852 s from a fresh process and 16.875 s after population construction. Median verification took 53.218 s from a fresh process. The phase-timed runs had a 44.385 s median for constructing and authenticating the public population and a 9.868 s median for checking the three membership proofs and joint authorization. The highest observed peak RSS was 3,444,920 KiB (3.29 GiB).
