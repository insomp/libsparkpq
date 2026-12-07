# Can a ledger observer identify the recipient of a mint?

Give the observer two independently generated, honest public addresses on the same chain. Flip a fair bit $b$ and mint once to address $A_b$, using the same amount and public metadata in either case. The observer sees both addresses and the complete mint wire. It has neither candidate’s incoming key, a candidate scan or decryption oracle, nor the challenge payer’s retained coins or payment record. Use fresh independent encapsulation coins, salt and nonce. The game concerns this mint alone. The payer already knows its destination. A separate game asks whether it can recognize a later spend.

The wire contains a one-byte version, a 48-byte commitment $C$, a 1,088-byte ML-KEM-768 ciphertext $E$, a 12-byte nonce and a 56-byte authenticated ciphertext, totaling **1,205 bytes**. The encrypted opening is the eight-byte amount and 32-byte salt. The commitment hashes the full encoded address and opening. Associated data $D$ frames the fixed protocol label, shared chain, $C$ and $E$. The AES-256-GCM key is the first 32 bytes of the domain-separated hash of the KEM shared secret and $D$.

For each fixed choice $b$, compare the real experiment with the following successive changes.

1. Keep $E$ and replace its shared secret with an independent uniform 256-bit string. This uses shared-key pseudorandomness for an honest encapsulation under each candidate key.
2. Replace the derived AES key with an independent uniform key. With a domain-separated ideal KDF, the two experiments agree unless the observer queries the KDF on the hidden secret and the actual $D$. With $q_K$ classical queries the probability is at most $q_K/2^{256}$.
3. Encrypt 40 zero bytes under this one-use key and the same nonce and $D$. One-use nonce-respecting AEAD plaintext indistinguishability applies even though the reduction chose the salt and included its commitment in $D$.
4. Replace $C$ with an independent 384-bit string and form the associated data and ciphertext consistently. In the classical random-oracle model for the framed note hash, programming the commitment at the true opening is observable only if the hidden uniform salt is guessed. This costs at most $q_C/2^{256}$ per candidate world for $q_C$ queries.

Now only $E$ depends on the choice of recipient. The remaining wire fields can be generated from $E$ and independent randomness. Ciphertext recipient anonymity under the two known public keys completes the comparison. This is a conditional classical argument for the encoded wire. Ordinary IND-CCA confidentiality alone does not establish recipient anonymity or certify 128-bit post-quantum privacy for the composition. [CRYPTREC evaluation of ML-KEM, §4](https://www.cryptrec.go.jp/exreport/cryptrec-ex-3502-2025.pdf)
