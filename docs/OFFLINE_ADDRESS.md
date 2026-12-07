# Noninteractive offline BLOOM address experiment

**Separate suite, research only. Not Firo consensus, not production cryptography.**

Unlike the previous interactive invoice protocol, a recipient publishes a reusable
address once and may then be entirely offline. Sender uses only the public address
and fresh ML-KEM-768 encapsulation randomness. On recovery the receiver needs only
its seed, chain identity and the public chain's notes; no preissued invoice book.

## Construction

Over the original BLOOM ring, let recipient master secret s consist of 16 binary
polynomials, P=A0*s. Keep the original Set I master A block. Derive an independent
two-row public mask matrix A1 with 40 binary polynomial columns. Domain-separate the entire offline suite from the existing one-time suite.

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
keyed hash z=SHAKE256("FiroPQ/offline-tag/v2" || first256bits(s) || N,32).
The public tag is **only** the injectively packed 256-bit keyed-hash output z:
for two rows of 64 coefficients, u_i[j]=z[(2*i)*64+j]+2*z[(2*i+1)*64+j].
This is still a linear map B of the committed binary witness, but B has zero
columns for the master secret and mask and the coefficients 1 and 2 on the
four result polynomials. The upstream proof machinery verifies the tag relation;
this changes the original random-B tag construction and requires a new security
proof. No linear reusable master tag remains in the public output. Inversion
of the packing reveals only z, which is intended to be public; collisions of
tags are exactly collisions of z. Secret z must be deterministically and correctly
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
An earlier version (with a linear master/mask term) passed the full 64-member
proof benchmark at 655481 proof bytes, 6273 ms signing, 1447 ms verifying in
FiroPQ CI 47829916218. The revised tag-only variant requires its own test result.
The full 64-member augmented membership proof is an opt-in feasibility benchmark:
`sparkpq_bloom_offline_tests --prove`. Check actual CI results before asserting
successful full proving. No million-member claims for this suite.

This design eliminates the direct linear master-tag subtraction test by not
publishing a master-tag term at all, but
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

## Isolated-node feasibility wire
Carrier v2 uses distinct root, setup, funding and message domains; old proofs
and address versions cannot be mixed. It authenticates the same bounded 128-coin
state and 64-member cover as the original carrier, but allows at most 900000
payload bytes and 800000 proof bytes. New notes must be version 2 and 1317 bytes.
Key and 384-bit nonce uniqueness are checked globally in this bounded state.
A native regtest node must separately permit the larger payload and block weight;
no public network limits should change. This is a disposable-regtest-only
feasibility path, not a production activation design.
