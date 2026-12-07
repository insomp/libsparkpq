# Can BLOOM-LRS support a 20 KiB Firo Spark payment?

Poramin Insom, Firo · Research discussion draft · 8 December 2026

The first prototype worth building is a **joint two-input, two-output proof with separate hidden positions and one wallet authorization**. Start from the packed rank-8 Module-LWR payment. Open the selected coin's ownership and value fields at the same hidden position. Prove one transaction balance and all new output ranges. In an ordinary same-wallet payment, the prover can commit to the common owner key once. Each incoming coin still has its own mask, value opening, and stable tag. This preserves the offline-address research direction and gives a concrete test of multi-input savings.

## What already fits

| Statement at 16,777,216 positions | Median proof plus tags | What was exercised |
| --- | ---: | --- |
| Bare hinted BLOOM-LRS | 19,214 B | One hidden signing key, a 256-byte key image and a short public message |
| Original packed payment | 34,039.5 B | Spend one funded input, create one private output and pay a fixed public fee |
| Adaptive packed payment | 32,613 B | Same four spends, smaller rounding relation, compact hints and public reconstruction |
| Target | 20,480 B | One complete proof and all its tags, counted separately from output envelopes |

The payment run had 64 funded outputs and 16,777,152 synthetic positions. Two payers independently sent coins to one offline address. Its recipient restored both notes, spent each, and repeated the authorizations in the opposite order. The shorter proofs passed public verification and rejected fresh double spends. The adaptive median took 2.179 seconds to prove and pack, and 1.111 seconds to receive and verify after preparing the ring. The raw ring occupied 8 GiB. Privacy against a sender retaining its coins' complete issuance transcripts, 128-bit post-quantum security, and deployment-wide anonymity each need independent evidence.

[Per-proof measurements and public replay](../measurements/2p24/README.md) · [Bare signature measurements](bare-signature-medians.csv)

## New two-input, two-output balance experiment

The reference circuit enforces exact 64-bit value conservation with eight radix-256 equations. Seven signed carry bytes occupy 56 constrained binary coefficients of a degree-64 polynomial. The public fee and transparent payouts enter as one checked integer total. Every input and private output must already be bound to its own amount bits and satisfy the monetary policy range. The maximum absolute limb residual is 58,395, below the field modulus of 65,437. The reference reproduced all 1,600 arity pairs from 1–100 inputs and 1–16 private outputs, and rejected 3,200 changed amount or carry witnesses as well as field and machine-word wraparound cases.

A standalone native experiment proved openings to four independently blinded amount commitments and that their amounts balanced for a two-input, two-output case. Three accepted serialized proofs measured **26,905, 26,932 and 26,921 bytes**. Public verification used a separate process. All candidate rows carried the same public statement, so this control provides no ring anonymity. It carries no tag, recipient encryption, or spending authority. A complete payment would need to incorporate the amount relation into the ownership proof to share the work. Appending this standalone proof would already exceed the 20 KiB budget by 6,441 B at its median.

[Amount equations and boundary tests](radix_balance/README.md) · [Native opening proof and reproducible measurements](native-balance-probe/README.md)

## Three constructions to test

| Candidate | Concrete experiment | Criterion for continuing |
| --- | --- | --- |
| Joint packed BLOOM payment and smaller opening proof | For each input, use the same private index for ownership, amount commitment and per-coin nullifier input. Use separate indices across inputs. Share the owner witness where appropriate, prove integer balance once, and aggregate each output's hidden range. Try a native-ring opening argument that reduces transmitted masked response vectors. | First match the current one-input proof. A replacement for both response vectors, including its commitments, challenges, norm proofs and framing, has a median budget of 10,133 B with other fields fixed. Then measure a complete two-input/two-output proof with change. |
| BLOOM-native one-time signing keys | Research offline key derivation for distinct binary signing witnesses, a unique tag per coin, and a funded value opening bound to that same coin. Batch the confidential value and output-range equations in the membership proof. | Demonstrate unique tags even against a malicious owner, payer-unlinkability with issuance randomness retained, recipient-only spending, and full-view tag discovery without spending authority. An unchanged bare hinted signature leaves just 1,266 B for all extra evidence. |
| Authenticated global coin set | Commit to the same canonical set for all recipients. Separately test certifying the existing public fold, and proving selection of a hidden row in a joint payment argument. | Count authentication, updates, witness acquisition, all opening proofs and singleton verification cost. Certifying only the public fold reduces no response bytes. The joint lookup must bind the same eligible coin to ownership, amount and tag while hiding the position. |

A native opening is an experimental design choice. A previous generic toolkit run estimated about 117,650 B for a zero-knowledge replacement for two responses in a simpler synthetic relation. Even that larger argument omitted parts of the actual payment verifier. The exact acceptance equation, transcript, modulus, masking and norm bounds matter before comparing bytes. The candidate based on one-time keys has a separate open cryptographic problem. Key encapsulation alone gives the generating payer the shared secret. A derived binary signing key must additionally require the recipient's spending secret, and the tag must remain recognizable to an authorized full-view wallet without becoming recognizable to that payer.

[Opening and folding evidence](folded-openings.md) · [One-time signing key candidate](native-bloom-lane.md) · [Global-set constructions](set-membership.md) · [Comparable protocols](bench-peers.md)

## Spark operations and byte accounting

Require authenticated public mint funding, private-to-private payment, change including zero value, transparent redemption and mixed recipients, public fees, output ranges, multi-input authorization and double-spend rejection. Record offline diversified receiving, scanning and recovery, incoming-only and full viewing, delegated spent detection and spend authorization as separate operations. Account for public address signatures, Spark Names, payment disclosure and threshold signing independently. Characterize asset extensions and any transition from existing funds by their own issuance and authorization rules. Reusing Spark semantics with new PQ keys and proofs would require explicit versioning.

Firo V2's proof format allows up to 100 private inputs and 16 private outputs, subject to consensus and transaction limits. At the experimental 64-byte tag length, 100 tags leave 14,080 B for all other proof data. At the bare BLOOM-LRS 256-byte tag length, 100 tags alone occupy 25,600 B. Sixteen current prototype output envelopes occupy 27,216 B. For each transaction shape report proof plus every tag, envelope and output bytes, and total serialized transaction bytes. A block aggregate and its amortized cost would answer a separate question.

[Operation-by-operation requirements](spark-operations.md) · [Firo Core proof format](https://github.com/firoorg/firo/blob/05f23848a3a40e508186788cd8bb6fe72ccf329c/src/libspark/spend_transaction.h) · [Lelantus Spark](https://eprint.iacr.org/2021/1173)

## Benchmarks that decide between designs

1. Prove a private payment with change and a two-input consolidation. Include fee, public exits, destination ciphertexts in the signed context, each input's tag, each private output's range, and no modular wrap in balance. A two-coin swap or separate proof for each input cannot supply a two-input measurement.
2. Exercise same-wallet inputs and recover two independently funded notes to a repeated offline address. An incoming-view key must identify a note, a full-view key must additionally identify its spend, and neither key may authorize spending. Verify duplicate-tag, wrong-anchor, changed-destination, zero-change and out-of-range controls. Formalize the malicious-payer, malicious-owner and viewing-key adversaries separately.
3. Measure individual transactions at the intended maximum arities and at multiple eligible-set sizes. Publish distribution and worst observed proof bytes, prove and verify times, ring or accumulator construction and update costs, peak RAM, environment, funded population, and public signed frames. The 200 ms singleton-verification goal includes proof decoding and checking on a prepared anchor; also give the cold cost. At 512 B per member, 2²⁵ positions require 16 GiB and 2²⁷ require 64 GiB. Retaining an 8 GiB cap requires a smaller representation or a different verifier-state model.
4. Before assigning a 128-bit PQ security level, analyze the binary-input Module-LWR distribution and secret correlations, tag uniqueness and payer unlinkability, binding and extraction after any extra rounding, challenge repetition, and the complete Fiat–Shamir argument in the chosen quantum model. Report classical and quantum cost assumptions separately.

The current figures identify where to spend the next research effort. Neither a complete 20 KiB Spark proof nor a 200 ms (2^{24})-position verifier has been demonstrated by these experiments. The candidates are alternatives for evaluation.

[Two-page IEEE-format research brief](sparkpq-options.pdf) · [Editable LaTeX source](sparkpq-options.tex)

[Runnable byte-budget calculation](budget.py)

The two-input balance control was repeated with fresh blinding and proving randomness. The canonical repeat had a median proof of 26,911 B. An independent rebuild and replay had a median of 26,916 B. All three runs are standalone balance controls. [Canonical repeat](native-balance-probe/prove.csv) · [Independent repeat](native-balance-probe/independent-prove.csv) · [Independent replay](native-balance-probe/independent-verify.csv)
