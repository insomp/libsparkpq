# Noninteractive offline BLOOM address experiment

**Separate suite, research only. Not Firo consensus, not production cryptography.**

Unlike the previous interactive invoice protocol, a recipient publishes a reusable
address once and may then be entirely offline. Sender uses only the public address
and fresh ML-KEM-768 encapsulation randomness. On recovery the receiver needs only
its seed, chain identity and the public chain's notes; no preissued invoice book.

## Construction

Over the original BLOOM ring, let recipient master secret s consist of 16 binary
polynomials, P=A0*s. Keep the original Set I master A/B blocks. Derive an independent
two-row public mask matrix A1 with 40 binary polynomial columns and public tag blocks
B1,B2. Domain-separate the entire offline suite from the existing one-time suite.

The address contains P and a reusable ML-KEM-768 encapsulation key (separate incoming
view root), chain and suite ID. The payer encapsulates to that key, derives a fresh
256-bit mask seed and AEAD key by HMAC-SHA512 with disjoint labels, and expands the
mask seed to 40 binary polynomials r with SHAKE256. Coin public key is
P' = P + A1*r. The sender knows r but not s; the recovered binary witness is (s,r).
The amount commitment and encrypted opening use the existing arbitrary-value
construction. Note version 2 contains KEM ciphertext, random AES-GCM nonce, sealed
amount and opening, authenticated to chain, suite, P', commitment and ciphertext.
No master public key or reusable address appears in the note or coin key encoding.
Incoming view key can recover notes/amounts without the spending root. Spent status
needs the spending witness in this initial design.

The naïve extension u=B0*s+B1*r is NOT used: two known payments allow their sender
to subtract B1*r from candidate tags and compare the result. Instead bind a
384-bit nonce N=SHAKE256(domain || suite || P',48) to the selected coin using six
additional polynomial rows in the same BLOOM recursion. Compute the fixed-input
keyed hash z=SHAKE256("FiroPQ/offline-tag/v1" || first256bits(s) || N,32).
The tag remains a BLOOM linear map of a larger binary witness:
u=B0*s+B1*r+B2*bits(z). The original linkability machinery is used, no alternative
ring signature or unrelated selector. Secret z must be deterministic and correctly
derived inside the very same proof.

The SHAKE256 circuit is expressed through sparse coefficient equations over binary
variables, using e.g. x+y=z+2c to prove XOR and AND simultaneously. Each gate has
small integer residual (far below p); the existing sign-homogenized Type-2
linear batching enforces the equations. The Keccak-f circuit includes all 24 rounds
and exact SHAKE padding. Six nonce rows bind the selected public key hash; the
original value rows still bind old and fresh amount commitments. This is a new
statement, not the upstream unchanged proof parameters.

## What is and is not established

Offline send, recovery, independent view scan, note tamper tests, exact circuit
evaluation against OpenSSL SHAKE256, and arbitrary-value proofs are covered by tests.
The full 64-member augmented membership proof is an opt-in feasibility benchmark:
`sparkpq_bloom_offline_tests --prove`. Check actual CI results before asserting
successful full proving. No million-member claims for this suite.

This design is intended to prevent the simple linear tag correlation attack, but
does not establish sender-unlinkability, anonymity, non-frameability or a concrete
post-quantum security level. The public address leaks A0*s; keyed-hash security with
that auxiliary information, multi-user KEM key privacy, mask distribution, expanded
SIS/knapsack parameters and binding of the same value must be analyzed formally.
ML-KEM IND-CCA by itself is not a recipient-anonymity proof. A malicious sender
can always reveal its own payment information or create unusable notes. No protection
against side channels, KEM key substitution, transport metadata, or wallet compromise
is established. Incoming view key can track incoming payments; full outgoing view
semantics are not implemented. Address version 2 is incompatible with old suite.
The expanded circuit contains hundreds of thousands of bits; original Gaussian
width formulas and ABDLOP parameters are not validated for these dimensions.
Proof sizes may exceed Firo's current payload limits. Do not enable this mode in
native consensus before independent cryptographic review and a new wire/activation
design. Never real funds.
