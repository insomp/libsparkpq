# Hiding of the ideal two-row address mask

**Statement.** Let $R=\mathbb F_{65437}[X]/(X^{64}+1)$. Draw a public matrix $A\in R^{2\times40}$ uniformly, a binary polynomial vector $r$ uniformly from all $2^{2560}$ choices, and $U$ uniformly in $R^2$, independently. For any fixed public recipient key $P\in R^2$, the total variation distance between $(A,P+Ar)$ and $(A,U)$ is at most

$$
\tfrac12\sqrt{65437^{128}/2^{2560}}=2^{-257.13958476\ldots}
$$

This averages over the draw of the public matrix. The bound concerns one masked payment key. Two choices of recipient key can be compared through the common uniform distribution, at a cost of at most twice the stated distance.

## Proof

The order of 65,437 modulo 128 is 32. The finite-field factorization theorem for cyclotomic polynomials implies that every irreducible factor of $X^{64}+1=\Phi_{128}(X)$ has degree 32. Since $572^2=-1\pmod{65437}$, the two factors are $X^{32}-572$ and $X^{32}+572$. Their quotients are fields. In either quotient each coefficient of the reduction of a binary polynomial is $a_i+c a_{i+32}$, with $c=572$ or $-572$. The four choices of the two bits give four different residues. Thus the reduction is injective on binary polynomials in **both** fields. Every difference of distinct binary polynomials is consequently a unit in $R$. [Finite fields, §4.4](https://webusers.imj-prg.fr/~michel.waldschmidt/articles/pdf/FiniteFields.pdf#page=32)

For any different binary vectors $r,r'$, choose a differing polynomial coordinate. Its difference is a unit. Condition on all other matrix columns. Multiplication of each uniform entry in the remaining column by that unit is a permutation of $R$. The two entries are independent, so the probability that $Ar=Ar'$ is exactly $1/|R|^2$.

Write $M=2^{2560}$ and $S=|R|^2$. The probability of collision of $Ar$ and $Ar'$, averaged over $A$ and two independent uniform input vectors, equals $1/M+(1-1/M)/S$. Cauchy–Schwarz and averaging therefore bound the joint total variation distance to $(A,U)$ by $\frac12\sqrt{(S-1)/M}$. Adding fixed $P$ translates each conditional output and preserves uniformity. This gives the stated slightly looser bound. [Universal hashing and the leftover hash lemma, Stinson](https://cs.uwaterloo.ca/~dstinson/papers/leftoverhash.pdf)

## Alignment with the implementation

FiroPQ’s pinned regtest uses an offline suite from a separate libsparkpq submodule. The suite sets $A$ to two rows and 40 columns, expands its public seed with SHAKE256, performs the same two ring dot products, and adds the stored recipient public key. The implementation derives its 32-byte mask seed from the payer–recipient ML-KEM shared secret and expands that seed into 40 binary ring polynomials. [FiroPQ caller](https://github.com/insomp/firopq/blob/577bfea4b8ffdfb55d23c3466908a8558b59ec85/integration/node/pq_node.cpp#L38) · [Matrix and masking operation](https://github.com/insomp/libsparkpq/blob/df4f670738000db55d24d949bcb6371dedebcb04/experiments/native_bloom/native.cpp#L210-L236) · [Wallet payment](https://github.com/insomp/libsparkpq/blob/df4f670738000db55d24d949bcb6371dedebcb04/experiments/native_bloom/wallet.cpp#L285-L293) · [Coefficient ring](https://github.com/reubenyap/bloom-lrs/blob/dc348a1d8eacd739b6afbba37bd535acd6138988aba8d5c23d03d01aaa0073d5/include/bloom/arith.h#L10-L15)

At fixed setup and recipient address, the implementation’s deterministic mask expansion can produce at most $2^{256}$ masked keys, while $R^2$ has $65437^{128}$ possible keys. The distance of the implemented component from uniform is therefore at least $1-2^{256}/65437^{128}=1-2^{-1791.7208\ldots}$ for an unbounded observer. This support count gives no efficient decision algorithm. Any use of the ideal lemma for the deployed encoding needs a computational hybrid that accounts for the public seed/XOF setup and the expansion of a secret derived jointly with the note key. A public seed remains available to the observer, so treating the matrix as freshly random and independent of that seed would require an explicit setup or oracle argument.

A complete outsider recipient-privacy argument must additionally account for the ML-KEM ciphertext, the AEAD ciphertext and associated data, value commitment, repeated payments, legitimate oracle access, and the relevant quantum model. The payer already knows the payment mask and its own recipient. Hiding which public spend consumed that coin is a separate game involving the keyed spend tag, correlated public information and the proof transcript. This lemma gives no bound for that game or for a different protocol publishing extra mask-dependent rows.

Run `python3 check.py` to verify the arithmetic facts and bounds with the standard library.
