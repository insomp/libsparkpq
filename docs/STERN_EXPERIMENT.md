# Independent Stern-style LRS research experiment

**Not BLOOM, not the Quintyne-Collins–Slaughter–Yap extension, and not a secure parameter set.** Never use real secrets or funds. This optional target is a functional reference for the *relation* described by the Firo research abstract. It deliberately trades compactness for simplicity and reviewability.

## Relation and construction

Let `q > N`, `A` and `B` be public dense matrices over Z/qZ, `T` the ordered public-key matrix, `s` a binary vector, `v` a binary one-hot vector and `u = B*s`. We use the candidate key map `pk = A*s`; this is an independent choice, not confirmed by the Firo extension. Define `z = (s,v)`, `d = len(z)`, `x = (z,1-z)` and

```
M = [ A  -T  0 ]       y = [ 0 ]
    [ B   0  0 ]           [ u ]
    [ 0   1  0 ]           [ 1 ]
```

The relation is `M*x=y mod q`, `x in {0,1}^{2d}`, `weight(x)=d`. An extractor need not enforce the complement relation itself: every extracted first-half binary `z` satisfies the required equations, and every valid `z` can be padded to the required weight. Since `q>N`, the last equation forces the selector to contain exactly one 1, not just a sum modulo q. Reject duplicate and zero public keys. No security level is assigned to the supplied tiny matrices; even the key relation can be exhaustively searched.

For each of 256 independent rounds, sample a uniform permutation `pi`, uniform mask `r` in `(Z/qZ)^(2d)` and three independent 48-byte salts. Commit via domain-separated, length-framed SHAKE256 (48-byte output):

```
c0 = H(0, salt0, pi, M*r)
c1 = H(1, salt1, pi(r))
c2 = H(2, salt2, pi(r+x))
```

Derive unbiased ternary challenges from SHAKE256 of a digest of the canonical research statement, the ordered commitment list and a counter. Discard bytes equal to 255, map others modulo 3. The statement includes the profile ID (itself a hash of q, dimensions, rounds, bounds and both matrices), chain, ordered keys, message and tag. Every opening includes two salts and two vectors, with four-byte little-endian coefficients; permutations must be bijective, residues canonical and proof length exact.

- Challenge 0: reveal `pi,r`; verify c0 and c1.
- Challenge 1: reveal `pi,r+x`; verify c0 using `M*(r+x)-y`, and c2.
- Challenge 2: reveal `pi(r),pi(x)`; check binary weight and c1/c2.

For three accepting openings of the same commitments, binding gives the same permutation, the same permuted mask and the same permuted masked witness. Subtract the two unpermuted masks modulo q to extract a binary witness of weight d satisfying the linear relation. For an ideal interactive commitment scheme this gives a per-round knowledge error of at most 2/3, and `(2/3)^256` for independent parallel challenges subject to the usual extraction assumptions. **This is not a concrete security estimate for this Fiat–Shamir signature.** It is not a proof of post-quantum security or anonymity, and the statistical properties of the hash-based commitments, adaptive malicious rings, quantum rewinding/extraction, and key/tag relation need their own formal treatment.

For honest interactive transcripts: challenge 0 shows fresh random masks, challenge 1 shows fresh uniform masked witnesses, and challenge 2 hides the witness among all binary vectors of the same weight under a fresh random permutation. These observations motivate a simulator with hiding commitments; they do not establish LRS signer anonymity given the public tag and ring. In particular, correlation of A*s with B*s, binary-SIS hardness, alternate witnesses, malicious setup and non-frameability require analysis. The tiny test matrices trivially reveal secrets by exhaustive search. The implementation is variable-time, retains secret-derived memory, and is not side-channel hardened. OpenSSL RAND_bytes supplies randomness and EVP SHAKE256 supplies hashing; neither establishes security of the overall construction.

Proof size is `256*(240+16*(n+N))` bytes for n secret bits and N ring members, excluding the signature envelope. Linear growth and dense matrix work preclude million-member anonymity sets. This reference deliberately does not implement recursion, module-lattice optimized arithmetic, bimodal Gaussian sampling or committed sign parity; these remain research tasks for a compact BLOOM-style scheme. The design is separately domain-tagged and cannot interoperate with BLOOM or Firo Spark.

## Build and tests

```
cmake -S . -B build -DSPARKPQ_BUILD_TESTS=ON -DSPARKPQ_BUILD_STERN_EXPERIMENT=ON
cmake --build build -j2
ctest --test-dir build --output-on-failure
```

Requires OpenSSL 1.1.1+ Crypto. The optional target `sparkpq_stern` is not linked into default builds or Firo node. `sparkpq_stern_tests` uses actual proofs for sign/verify, changes to chain, tag, message, ring, malformed proofs and cross-ring linkability. Research ledger tests use genuine Stern membership/tag verification but **a fake monetary provider**, not range/balance proofs. No PQ coins, addresses, real wallet operations or Firo consensus activation are implemented.

Background: Lyubashevsky and Nguyen, BLOOM, IACR ePrint 2022/1307; and the abstract Stern-style valid-set framework in Zero-Knowledge Arguments for Lattice-Based Accumulators (J. Cryptology, DOI 10.1007/s00145-023-09470-6). This is an adaptation for research, not a claim of a novel provably secure scheme.
