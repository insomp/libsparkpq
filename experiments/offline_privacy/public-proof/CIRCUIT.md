# Hidden receiver and nullifier relation

The circuit authenticates one of four notes under an externally supplied two-level Merkle root. It checks the exact SHA3-384 and KMAC256 bytes used by the independent wallet fixture. All parties may know the public receiving addresses. The challenge record’s address stays private inside the spend relation.

| Public statement in byte order | Length |
|---|---:|
| Format version, equal to 1 | 1 |
| Chain identifier | 32 |
| Accepted Merkle root | 48 |
| Spent nullifier | 48 |
| Public withdrawal, unsigned big-endian | 8 |
| Public fee, unsigned big-endian | 8 |
| Digest of external transaction context | 48 |

The public wire is 193 bytes long. The statement parser rejects an empty withdrawal and values or sums outside the positive signed-63-bit amount domain. The external transaction context is public and its digest is part of the Fiat–Shamir statement. The application independently computes that digest and supplies the accepted root, chain and payment terms.

The 1,413 private bytes, in order, are the spending authorization key (32), nullifier key (32), receiver’s ML-KEM public key (1,184), note-opening salt (32), immutable outpoint (36), two sibling hashes (48 each) and a byte carrying the low two direction bits. Ring position is private. Unused high direction bits have no effect on the relation. The decapsulation key, shared encryption secret and AEAD ciphertext are unnecessary as private spend witnesses.

Using the hash framing and the coin representation in the wallet reference, the circuit reconstructs the anchor from its two private receiver keys, encodes the address, forms the note commitment from that address, the public withdrawal plus fee and the private salt, computes the `(chain,U,C)` leaf, and evaluates both private left/right choices. It separately computes KMAC256 using the same private nullifier key and U and the public chain. Its outputs are exactly 12 little-endian 64-bit words encoding the recomputed root and nullifier. No intermediary is an additional public input or output.

The implementation uses 35 full 24-round Keccak permutations for each complete evaluation. The SHA3-384 rate is 104 bytes; cSHAKE256's rate is 136. KMAC uses SP 800-185 byte padding, output length right-encoding for 384 bits, function name KMAC and the same customization string as the OpenSSL EVP_MAC call. Each permutation requires 600 64-bit word ANDs for χ. Two private byte-array swaps require 96 additional word ANDs. The AND count is 21,096 word gates. This is equivalent to 1,350,144 AND bit-lanes in the implemented word circuit; many upper lanes of the byte-swap gates operate on zero bits.

To crosscheck all four private positions with genuine fresh ML-KEM notes, first build the wallet provider according to its README. From this directory run:

```sh
c++ -O2 -Wall -Wextra -std=c++20 check_clear.cpp -o check_clear
python3 check_positions.py /path/to/independent-wallet ./check_clear
```

The clear checker has access to the secret witness. It is an auxiliary correctness oracle. Public proof verification uses the MPC-in-the-head verifier and does not call this checker.
