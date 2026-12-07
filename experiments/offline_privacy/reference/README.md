# Independent offline-address privacy fixture

This research reference models a reusable address and a recipient-controlled spent identifier. It compares the capabilities of a public payer, an incoming viewer, a full viewer, and a spending-key holder.

## Run

Use OpenSSL 3.5 or later with its ML-KEM provider and headers, a C compiler, Python 3, and the cryptography package with AESGCM. The recorded run used OpenSSL 3.5.9 and cryptography 50.0.0.

```sh
./run.sh
```

The script builds a local OpenSSL adapter and runs all controls. Its self-generated wallets and records are transient. Repeated runs use fresh randomized keys and notes. The retained checks log contains only outcomes and public byte counts.

## Wire format and keys

All fixed-width concatenations below use the listed order. LP(x) is a four-byte unsigned big-endian byte length followed by x. H(label, items) is SHA3-384 on LP("SparkPQ/independent/v1"), LP(label) and the separately length-prefixed items.

The receiver generates independent random 32-byte spending authorization and nullifier keys (ask and nk), and a 64-byte ML-KEM key-generation seed. Its public anchor is H("anchor", chain, ML-KEM public key, ask, nk). This anchor is the only public derivation using ask. No authorization tag dependent on ask is exposed.

| Object | Fields | Bytes |
|---|---|---:|
| Public address | version, chain, anchor, ML-KEM-768 public key | 1,265 |
| Public mint | version, C, encapsulation, GCM nonce, sealed opening with tag | 1,205 |
| Note opening | positive bounded uint64 big-endian amount, fresh 32-byte salt | 40 |
| Incoming view export | role byte, encoded address, 64-byte decapsulation seed | 1,330 |
| Full view export | role byte, entire incoming export, nk | 1,363 |
| Nullifier | KMAC256 with a 48-byte output | 48 |

The sender takes only the public serialized address and amount. It computes C = H("note", address, opening). The AEAD associated data is the framed note suite label, chain, C and the 1,088-byte ML-KEM encapsulation. It uses the first 32 bytes of H("note-key", shared secret, associated data) as an AES-256-GCM key. The recipient decrypts, opens C, checks the amount bound, and can scan notes after being offline. Other than chain context and fixed version, no recipient-specific address field is copied into the public record. The hash and KEM fields still require privacy arguments.

The normal mint uses OpenSSL-generated encapsulation randomness. For the retained-payer controls only, an extra provider entry point accepts OpenSSL’s documented testing parameter ikme, freshly generated for each test. A public-address-only payer subprocess records the supplied amount, salt, nonce, and encapsulation input. These reconstruct its note opening, shared key and mint bytes exactly. A separate ordinary-provider test exercises the default encapsulation RNG. The reproducibility check does not measure a payer’s guessing advantage. [OpenSSL ML-KEM KEM documentation](https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/)

## Ledger and private witness

U is a 32-byte canonical transaction identifier concatenated with the four-byte big-endian output ordinal. A fixture tree rejects duplicate U. Each leaf commits to the same pair (U,C) via H("leaf", chain, U, C). Tree positions or roots may change without changing U for a retained output. KMAC256 uses nk, input LP(chain) || LP(U), customization "SparkPQ/reference/spent/v1" and fixed output length 48. This experiment defines one spending domain. Any second accepted spend suite must preserve the same spent identity or use a separately proven migration rule. [NIST SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final)

The local checker receives the secret witness and recomputes the address anchor, C opening, authenticated membership of (U,C), integer conservation for a public withdrawal plus fee, and the nullifier. It demonstrates that each relation uses the same note and keys. Public transaction authorization, a zero-knowledge transcript, private change, consensus checks, crash-safe ledger updates and secure erasure are outside the implementation. Do not send the witness checker’s inputs to a verifier. Benchmark sizes apply to the address and mint; they exclude a spend proof.

An incoming viewer has the decryption secret and public address metadata. A full viewer additionally knows nk and can match a spent identifier against its recovered outpoints. The fixture exports the complete per-address viewing role. It does not claim the broader outgoing-payment or proof-delegation capabilities of other protocols. View roles are explicit byte formats and APIs. The toy Python process is not a secure hardware key boundary.

## Games the implementation still needs

For observer recipient hiding, give the observer two honest published addresses and generate the same public amount and metadata for a challenge mint sent to either one. Compare complete on-chain records and allowed auxiliary information. The payer knows the destination and can deliberately mark an outgoing record, so this game must specify honest challenge generation. Key privacy of the exact KEM–DEM and hiding of the coin commitment are both needed.

For payer-to-spend unlinkability, allow colluding payers to retain all their own mint inputs and transcripts. Use challenge coins to the same honest address with distinct authenticated outpoints and matched amounts, root, destination, fee, transaction shape and other observable leakage. Permit other spends but exclude exposure of the challenge viewer’s nk, spending secrets and later observations that directly reveal which challenge coin was spent. The adversary distinguishes which challenge is consumed. Unique, stable identifiers, deterministic nullifiers, key separation and functional tests are only prerequisites.

Quantitative privacy requires a PRF analysis in the presence of the joint recipient anchor, hiding of public mint fields, and a suitable quantum-secure ZK and extraction argument. Current tests exercise role boundaries; they neither establish that the exact ML-KEM/KDF/AEAD composition is recipient-anonymous nor demonstrate 128-bit post-quantum privacy.
