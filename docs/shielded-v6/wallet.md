# Diversified shielded wallet

One incoming viewing key scans the addresses that its wallet issued. Each address carries a 16-byte diversifier, a 1,152-byte diversified Kyber public key, a two-polynomial ownership image and three diversified public signer roles. The SPA6 descriptor is 2,260 bytes including its chain identifier, framing and checksum. The wallet can issue any index from 0 through 1,048,575, including sparse selections.

| Capability | Secret material | Operations tested |
|---|---|---|
| Incoming key encoding, 1,157 bytes | Shared Kyber decryption root and diversifier key | Derive addresses, recover an address index, authenticate the label, amount, memo, blind and role masks |
| Full key encoding, 1,221 bytes | Incoming material plus the independent 512-bit binary nullifier key | The same operations and computation of the spent note’s 48-byte nullifier |
| Tracking wallet | Separate 768-bit binary ownership witness plus full viewing material, derived from a private root | Recover the complete membership and value-opening witness |
| Signer device | One independent approval secret | Contribute one response to a reviewed spend |

Address derivation uses an AES-256 permutation of the index and independent SHAKE256 streams for the ownership diversifier, address-role masks and Kyber noise. The address’s ownership image binds both the wallet’s spending key and its nullifier key. The sender adds a new blinding vector to that image and derives a fresh mask for each published role. The two typed-commitment rows use the same 1,024 blinding bits as the one-time ownership image. A publicly checkable bootstrap note derives those bits from the chain, its fresh K-PKE ciphertext and its fixed asset. An ordinary note derives them from the sender’s secret encapsulated message.

The 2,447-byte SPN2 note carries the public ownership image, typed commitment, masked roles, 1,088-byte K-PKE ciphertext, one-byte view tag and AES-256-GCM ciphertext. The authenticated plaintext includes the 16-byte diversifier, issuance flag, asset, 64-bit amount and up to 31 memo bytes. Scanning decrypts with the shared secret, recovers the index, re-encrypts under the rebuilt address, and checks the owner, both commitment rows and all three roles before returning a receipt. The scanner runs locally. Private key and opening files use mode 0600 inside wallet directories created with mode 0700.

## Issuing and scanning addresses

The Linux wallet tool records an index before publishing its descriptor. The default address has index 0. Issuing index 7 adds just that index. A correctly encrypted payment to index 6 remains ineligible until the wallet explicitly issues index 6. This check applies to wallet opening, incoming and full viewing scans, and the transfer prover’s input selection. The portable library can read issued-index records and scan on other systems.

```sh
sparkpq_shielded_wallet_v6_tool init "$chain" receiver address-0.bin
sparkpq_shielded_wallet_v6_tool address "$chain" receiver 7 address-7.bin
sparkpq_shielded_wallet_v6_tool export-ivk "$chain" receiver incoming-0-7.bin
sparkpq_shielded_wallet_v6_tool export-fvk "$chain" receiver full-0-7.bin
sparkpq_shielded_wallet_v6_tool scan "$chain" incoming-0-7.bin payment.bin
```

Each view export includes a wallet-bound, checksum-checked snapshot of the indices issued at export time. With `n` issued indices, the snapshot adds `41 + min(3*n, 131072)` bytes. For indices 0 and 7, the incoming export is 1,204 bytes and the full export is 1,268 bytes. A wallet with only index 0 exports 1,201 and 1,265 bytes respectively. Export a fresh viewing file after issuing another child. Keep the private issuance record `issued-indices.v1` in wallet backups. Its checksum detects corruption and records copied between wallets. A holder of the viewing secrets can recompute it.

Writers serialize updates with a wallet-directory lock, flush a new file, atomically replace the registry, and flush the directory before returning the descriptor. If publication is interrupted after recording the index, rerun `address` for that index with a fresh output path. The operation returns the same descriptor. Fresh processes see the complete old or new record.

**Migration.** A pre-registry wallet directory can recover index 0 from its saved `address.bin` after checking the descriptor against the wallet keys. Reissue each known older nonzero index and export fresh viewing files. A key-only legacy view file carries no issuance history and credits no address until replaced. A damaged registry or a mismatched saved default descriptor causes an error.

**AEAD scope.** A fresh random K-PKE message contributes to each receipt key. The implementation derives a 96-bit nonce from the same chain, message and K-PKE ciphertext with a separate domain. This nonce is deterministic for that input tuple and varies across receipts. Manuscript rule R1 specifies a one-time AEAD with a fixed nonce. The implementation’s functional tests cover receipt validation. A security argument transferring the manuscript’s AEAD theorem to this construction remains open.

## Reproduction

The v6 wallet accepts bootstrap amounts from 1 through 18,446,744,073,709,551,615 in each asset’s smallest unit. The host applies its own funding and native money-range checks. For example, issue a note for 100,000,001 test USDC atoms and check its commitment from public data:

```sh
sparkpq_shielded_wallet_v6_tool issue "$chain" address-7.bin 1 100000001 issued.bin private-opening.bin
sparkpq_shielded_wallet_v6_tool verify-issuance "$chain" issued.bin 1 100000001
```

Verification checks both commitment rows against the claimed asset, amount and chain-bound issuance blind. The same check accepts historical v6 bootstrap denominations. Ordinary shielded payments continue to use private blinding.

With the native experiment and PQ wallet enabled, run the CTest targets below. The wallet test checks the boundary address, all asset labels, receipt recovery, both viewing capabilities, unique bootstrap owners, one-time payment keys, wrong-wallet rejection and altered KEM ciphertext, view tag, AEAD, owner and commitment rows.

```sh
ctest --test-dir build -R 'diversified_kyber|shielded_wallet_v6|shielded_issued_v6|shielded_transfer_v6_binding' --output-on-failure
```

The K-PKE test uses 24 diversified addresses under one decryption secret. An independent computation used the portable ML-KEM arithmetic and encoding routines in liboqs 0.15.0’s mlkem-native backend and Python SHAKE256 for the manuscript’s specialized noise inputs. The following SHA-256 digests pin the exact known-answer outputs. The inputs and test are in [diversified_kyber_test.cpp](../../experiments/native_bloom/diversified_kyber_test.cpp).

| Reference field | Bytes | SHA-256 |
|---|---:|---|
| Packed public key | 1,152 | `7987f6d128a3fa94121fb159b2642e1a192f8fa25b30644f530914235cd9f727` |
| Ciphertext | 1,088 | `adc944da52546c49a46b5fb8922ea4d2340cb76c3aa29f688fffa0259e802625` |

A separate CLI round trip created two wallet roots, exported each viewing tier, sent notes to indices 0, 1, 2 and 1,048,575 and attempted recovery with the unrelated wallet. In every case the authorized wallet recovered the sender’s exact 137-byte opening, the incoming viewer recovered the correct amount and index, the full viewer returned a 48-byte nullifier, and the unrelated wallet rejected the note.

The K-PKE mode uses the paper’s shared-secret, per-address-matrix construction and 64-byte encryption-coins stream. Its privacy analysis assumes the many-sample MLWE and random-oracle model from the supplied PQ Spark manuscript. The address mask, extended signer roster, typed value statement and chosen concrete hash domains form part of this experiment. The functional tests and known-answer vectors do not establish concrete security for the combined protocol.

The issued-address regression uses five concurrent writers, a restart, both kinds of viewing snapshot and a separate copy of the receiver keys to create a valid payment for an unissued index. It exercises proof-draft refusal before issuance and success after issuance, sparse and dense snapshot encodings, wrong-wallet records, and legacy directory and key migration.
