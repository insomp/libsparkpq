# Two independent payments to one offline receiving address

This local regression uses the native offline-v2 carrier of insomp/libsparkpq at df4f670738000db55d24d949bcb6371dedebcb04. It operates on the library's real funded mint, confidential spend, canonical wire parser and public proof verifier. The host test supplies authenticated synthetic funding contexts. The fixture has one 64-member cover and does not involve a Firo network.

## What runs

1. Publish and serialize the receiving address, then destroy the receiving wallet object. Fill 62 cover positions using 31 funded two-output mints. All background notes and both challenge notes have the same value.
2. Launch two fresh payer processes, with the public address, chain, previous public carrier state, and synthetic funding identifier. Each pays the common address once. The ledger verifies both mint proofs and admits both notes. Each payer records the private randomness used by its actual OpenSSL/liboqs wallet. The two payer processes share no wallet secret.
3. Restore the receiving wallet. An incoming-view scan and a full-wallet scan each find exactly the two intended notes among 64. The recovered spending witnesses independently match their published one-time keys.
4. Start from the same accepted 64-note state in two separate hypothetical histories. In one, spend the first payee receipt and then the second. In the other, reverse the order. Each spend has one private input, no transparent withdrawal, the same public fee of 1,000, and exactly the same original 64 cover members. By default each input of 12,345,678 pays a private payee 9,443,567 and returns 2,901,111 to the original owner in fresh private change. The optional single-output control sends the entire 12,344,678 to the private payee. The membership and value proofs must verify for every accepted transfer. The payee must decrypt the destination outputs, and the original owner must decrypt every change output. Each fee is debited exactly once.
5. The tag for either coin must agree across the two histories even though its ordinal spend, state root, destination envelope and proof randomness change. The two coins must have different tags. After both sequential transfers settle on the first branch, try spending each consumed coin again. Both retries use fresh authorizations, fresh outputs and the current ledger root. Each retry must reach the native spent-tag rejection and preserve the ledger state root.
6. Restart each payer in a fresh process with its saved randomness and public mint context. It must reproduce the entire original serialized mint transaction, including the ML-KEM ciphertext, value commitment and proof, byte for byte. Each payer uses 108 recorded bytes: 32 for ML-KEM-768 encapsulation, 32 for commitment blinding, 12 for the AES-GCM nonce, and 32 for its native proof seed. Temporary private inputs are removed after the run.

An honest matched spend experiment demonstrates functionality and the equality pattern of tags. It does not measure a payer's distinguishing advantage or prove that the complete transcripts hide spend order. The native tag key is part of a recipient master witness with a public lattice image. No full-transcript quantum-security theorem for this circuit follows from the checks. The payers know their original inputs and amounts. A sender who knows the input and fee can infer the single-output destination amount in that optional control. With two private outputs those two fields determine their sum. Both senders know which original mint they created. The challenge spends use matched amounts, fees and shapes in either order.

## Reproduction

On Debian or Ubuntu, install `build-essential cmake git curl python3 libboost-dev libssl-dev ca-certificates`. Use a GCC release that supports C++20, such as GCC 12 or newer, and CMake 3.16 or newer. With these prerequisites, run:

```sh
bash build_and_run.sh
```

The helper downloads pinned libsparkpq and BLOOM sources and the liboqs 0.15.0 source archive at commit `97f6b86b1b6d109cfd43cf276ae39c2e776aed80`. It checks the archive SHA-256 and all 11 reviewed BLOOM source hashes for revision `dc348a1d8eacd739b6afbba37bd535acd6138988aba8d5c23d03d01aaa0073d5`. It builds static liboqs with ML-KEM-768 and the native wallet in Release mode, then compiles and runs the private-payee-and-change fixture. All project sources and builds are inside a fresh temporary build directory printed on startup. The helper retains that directory so another run can reuse the binaries. Secret fixture files live in a separate temporary directory removed at exit. Pass `single-output` to the helper to run the alternate fixture. For cached sources, set `SPARKPQ_SOURCE_URL` and `BLOOM_SOURCE_URL` to the two Git repositories and `LIBOQS_TARBALL` to the exact pinned archive. The same checks apply.

To reuse an existing native-bloom Release build configured with the liboqs ML-KEM wallet, its static archive, and OpenSSL headers, run:

```sh
bash run.sh "$LIBSPARKPQ" "$NATIVE_BLOOM_BUILD" "$LIBOQS_ARCHIVE"
```

The default run uses a private payee and private change. To reproduce the additional single-output case, append `single-output` to the command. The four accepted spends per case comprise two hypothetical orders from the same mint ledger. `results.log` records the primary two-output run; `one-output.log` records the single-output control. The prove timer spans both proofs, excluding note creation and serialization. The verification timer spans canonical decoding, input-anchor validation, both proof verifications and state application.

The linker wrapper records the native wallet's calls to RAND_priv_bytes only during the two child payer operations. On the first run these bytes come from OpenSSL's ordinary private random source. The wrapper replays them only to check deterministic reconstruction in a disposable payer process. The test aborts if the expected random tape differs in length or if a byte of the reconstructed transaction changes. No sender or recipient private data are included in the published aggregate log. Timings are single-run wall-clock figures on a shared research host and vary with native proving retries and scheduling.
