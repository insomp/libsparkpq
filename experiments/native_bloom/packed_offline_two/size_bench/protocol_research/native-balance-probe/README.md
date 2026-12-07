# Native two-input, two-output balance proof

The proof opens four independent commitments to binary-encoded unsigned 64-bit amounts and proves the exact integer equality $v_0+v_1=v_2+v_3+f$, with an unsigned 64-bit public fee. Each commitment uses 24 independently sampled binary blinding polynomials and the same domain-separated public generators over the native degree-64 ring modulo 65,437. The amount vector holds the 64 bits of the value itself, including zero. Its coefficients are used directly in both the commitment row and the balance equations. This choice of amount encoding and generators requires conversion before reuse with wallets that commit to value minus one.

## Relation

For little-endian byte $j$, the prover enforces

$$
d_{0j}+d_{1j}-d_{2j}-d_{3j}-f_j+c_j-256 c_{j+1}=0,
\qquad c_0=c_8=0.
$$

Each $d_{ij}$ is an explicit linear combination of the original eight amount bits. Each interior $c_j$ uses three binary coefficients for $c_j+4$, giving a range of −4 through 3. The signed left side has absolute value at most 1,537, so a zero residue modulo 65,437 implies exact integer equality. Weighting the eight rows by successive powers of 256 cancels the internal carries. The 21 carry bits share one binary polynomial, whose remaining 43 coefficients are unused. In total there are 101 binary witness polynomials.

The pinned BLOOM engine expects a ring of at least 64 columns. The verifier repeats the identical public tuple of four commitments in every column at depth zero. This makes every possible selection enforce the same commitment equations. The verifier reconstructs the 32 KiB auxiliary ring from public data. The proof authenticates amount openings and balance. A payment protocol would additionally have to bind the input commitments to owned funded coins, bind outputs to recipient envelopes, supply nullifiers and enforce ledger rules. The research proof uses the backend's nominal sec128 profile and custom dimensions. The commitment binding, hiding and concrete post-quantum security of this composition require analysis.

## Measured evidence

Each verification ran as a separate process receiving only the public statement and proof. The statement is exactly 524 bytes, comprising a four-byte version marker, eight-byte little-endian fee and four 128-byte canonical commitments. The reported proof length includes the ANH1 marker and canonical hinted encoding. This statement carries no linkability tag or recipient envelope.

| Fixture | Proof bytes | Prover attempts | Prove and encode | Public setup | Decode and verify |
| --- | ---: | ---: | ---: | ---: | ---: |
| Carries across bytes | 26,911 | 2 | 52.0 ms | 21.1 ms | 31.4 ms |
| Sum above $2^{64}-1$ with equal right side | 26,907 | 1 | 50.3 ms | 30.7 ms | 39.6 ms |
| Zero amounts and fee | 26,924 | 4 | 114.8 ms | 22.7 ms | 36.7 ms |

Four fresh signatures for invalid witnesses were rejected. They exercised a fee changed by exactly 65,437, a wrong interior carry, equal increases in an input and output with unchanged commitments, and a difference of exactly $2^{64}$ at the top limb. Six additional mutations of public data and encodings were rejected. Test values are public fixtures. Fresh OS randomness supplies all commitment blindings and proving coins. The results establish functional behavior on those cases. This single local run used an Intel Xeon Platinum 8573C and GCC 14.2. [Prover measurements](prove.csv) · [Public verification and frame hashes](verify.csv)

## Reproduce

Use Linux with C++20, CMake, Python 3 and Boost headers. Check out libsparkpq at `8c5885de51ee6616772f61934f8b07ee5652a56e` and bloom-lrs at `dc348a1d8eacd739b6afbba37bd535acd6138988aba8d5c23d03d01aaa0073d5` or an upstream checkout matching all eleven pinned source hashes. From this directory run

```sh
bash reproduce.sh /path/to/libsparkpq /path/to/bloom-lrs new-results
```

The script builds the pinned library by default. Set `PACKED_CMAKE_BUILD` to reuse a build of those same sources. The output contains public statements, proofs and timing CSVs for the newly generated instances. Each proof is randomized. Setup times cover constructing public parameters and hashing the auxiliary ring. Decode-and-verify times include canonical re-encoding and the native arithmetic verifier. [Pinned libsparkpq](https://github.com/insomp/libsparkpq/tree/8c5885de51ee6616772f61934f8b07ee5652a56e) · [BLOOM-LRS source](https://github.com/reubenyap/bloom-lrs)

The discussion paper quotes the first three accepted proofs (median 26,921 B). The first verifier measured decoding and native verification. The canonical and independent repeats also re-encoded the received frame. The original run's measurements are transcribed from the run log and the recorded frame sizes were checked against retained public files. Fresh signing randomness changes individual sizes and times.

[Initial proving measurements](initial-prove.csv) · [Initial verification](initial-verify.csv) · [Independent repeat](independent-prove.csv) · [Independent verification](independent-verify.csv)
