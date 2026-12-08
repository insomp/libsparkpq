# Range-proof parameters in the funded membership benchmark

The packed member's 32-bit proof modulus falls below the sufficient Q1 bound in Reuben's *PQ Spark: soundness of the multi-input transaction proof* (7 December revision, pp. 5–6). The fixed-denomination specialization narrows the witness from 289 to 258 polynomials. At depth 7 its Q1 cutoff is still 16,951,621,459, versus the implemented modulus of 4,294,564,873. The separate Q2 inequality holds for each row. These results identify a gap in applying that draft's proof to this experiment. They do not establish that an invalid transaction can be accepted.

| Member profile | Witness polynomials | Depth | Q1 minimum modulus, actual projected vector | Q2 minimum modulus, actual projected vector |
| --- | ---: | ---: | ---: | ---: |
| Original packed | 289 | 0 | 19,555,535,719 | 663,843,036 |
| Original packed | 289 | 6 | 19,963,348,074 | 664,093,827 |
| Original packed | 289 | 7 | 20,031,329,506 | 664,135,591 |
| Fixed denomination and weighted rounding | 258 | 0 | 16,502,055,262 | 592,643,296 |
| Fixed denomination and weighted rounding | 258 | 6 | 16,887,386,191 | 592,894,058 |
| Fixed denomination and weighted rounding | 258 | 7 | 16,951,621,459 | 592,935,813 |

## Calculation

Write $m$ for the number of witness polynomials, $k$ for the recursion depth and $d=64$. The packed member uses $m_1=m+k+1$ Ajtai polynomials and $q=65{,}437\times65{,}629$. Its public verifier applies the projected response bound $B_e^2=(41/25)^2\times256\times337(md+k+2)$. The draft's range lemma sets $B'^2=4B_e^2/26$. Q1 requires $q\geq41NB'$. Q2 requires $q>B'^2+B'\sqrt{N}$. The CSV gives the smallest integer satisfying each inequality. The script uses exact rational arithmetic and integer square roots.

The draft includes the sign inside the Ajtai vector and writes $N=m_1d$. The current back end projects $N=m_1d+1$ coordinates, including a separate sign. The table uses this actual length. The CSV also gives the Q1 bound obtained by substituting the draft's printed dimension literally. Both conventions give the same pass/fail outcome.

For the original member, the 289 polynomials consist of 56 for the ownership preimage, 1 for value, 48 for the funded and refreshed opening blinds, 8 for the tag inputs, 16 for the rounding remainder and slack, and 160 for masking the two roles. The fixed-denomination profile uses 56 for ownership, 1 for a polynomial constrained to the public constant one, 24 for funded blinding, 8 tag inputs, 9 rounding witnesses and the same 160 role-mask polynomials. The two device approvals have their own witnesses and are outside this member-only calculation.

## Fixed-denomination relation

Both versions authenticate the same funded coin and tag. The new proof checks the funded commitment against the public principal and the hidden funded blind. It checks the public refresh against its deterministic commitment. A binary polynomial supplies the constant one in both rows. Its constant coefficient and the sum of all 64 coefficients must both equal one modulo 65,437, which forces the other 63 coefficients to zero. Restoring the public value bits and the deterministic refresh blind extends this witness to the original relation. In the other direction, an opening of the same refresh to a different amount would violate the existing value-commitment binding assumption.

The final rounding bucket contains residues 65,280 through 65,436. Seven low binary planes represent 0 through 127. In that bucket the eighth bit adds 29, covering 29 through 156. In every other bucket it adds 128, covering 128 through 255. A single binary correction plane enforces this public choice at each coefficient. Some top-bucket remainders have two binary encodings, and both give the same tag. The original and specialized versions therefore feed identical tag bytes to the same spent-tag set.

## Limits on applying the draft

The draft's composite-modulus sign argument also needs Q3. The prover commits the sign in its Ajtai vector and the verifier enforces a separate tight sign-response norm bound. The benchmark's membership proof lacks that separate response and check. The paper's proof requires both the sign construction and its inequality. Its multi-input result concerns one transaction proof with a shared wallet key. It does not analyze the benchmark's terminal challenge shared across three provers. See the soundness draft pp. 8–9, 11 and 17 and *PQ Spark protocol* pp. 2–3 and 12–13.

The draft's rounded tag uses eight independently sampled public ring elements and eight binary nullifier-key polynomials bound in the coin. Its estimator results concern that coin and those proof parameters. The benchmark instead packs eight binary public inputs and derives the tag keys from the tracking witness. Functional equivalence of the optimized rounding bounds preserves the benchmark's tags. It does not give these two constructions the same privacy argument.

From this directory, reproduce the CSV with `python3 range_conditions.py > range-conditions.csv`.

## Which paper parameter to test next

Hold the measured JFS2 width and current response bounds fixed for an initial arithmetic screen. At depth seven the Q1 minimum is 16,951,621,459. Section 1.11 of the specification uses at least one bit of Q1 margin. In this screen that requires q of at least 33,903,242,918.

| Paper coefficient width | q = 65,437 × q₂ | q / present Q1 minimum | Clears one-bit margin |
| --- | ---: | ---: | --- |
| 32 bits | 4,294,564,873 | 0.253 | No |
| 34 bits | 17,161,573,057 | 1.012 | No |
| 36 bits | 68,325,978,113 | 4.031 | Yes |

The 36-bit modulus is the first listed candidate worth costing at this width. Changing the sign construction or commitment dimensions changes the bounds. Recompute Q1, Q2, Q3 and the binding and hiding estimates for the final membership and device statements. The current backend stores ring coefficients in 32-bit words, so a higher-modulus build also needs exact wide multiplication, reduction, serialization and common prover/verifier test vectors. These are requirements for evaluating the candidate, not evidence of its security.

For proof size, budget the membership relation and the distributed role authorizations together before implementing a new prover. At depth seven the specialized membership response alone is roughly 55,000 bytes and each signer response is roughly 24,000 bytes. The combined budget for a 20 KiB proof is 20,480 bytes. A candidate should specify the actual serialized field sizes for the full funded statement, including threshold authorization. Any new threshold protocol also needs an argument for malicious participants, aborted rounds and privacy of the hidden spending index.
