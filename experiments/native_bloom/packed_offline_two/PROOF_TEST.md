# Rank-8 packed proof over two native offline receipts

The original packed benchmark uses a fixed witness and artificially constructs the rest of its ring. This driver exercises the same rank-8, eight-bit rounding, native BLOOM proof equations over real, natively issued inputs. It forms four spend authorizations from two incoming notes in both possible orders. The 64 funded rows have no synthetic signer marker. A separate native wallet process creates and restores the coins.

## Test statement

Input membership, split ownership, original positive amount, one new private value commitment, the fee and the rounded 64-byte tag are checked in the same proof. The public mint header contains two ownership-key polynomials and one amount-commitment polynomial, with 64 coefficients per polynomial. Canonical admission adds one row of 64 packed words for eight independently derived binary input lanes. Each ranked field value occupies two bytes in the ring. This is 512 raw ring bytes per position.

Both challenge inputs belong to one offline owner. Each has an independent ML-KEM-derived 40-polynomial mask and separate 24-polynomial value blinding. The restored recipient recovers each note's 56-polynomial ownership opening and its value blinding. Those openings feed the original binary rank-8 proof. The two output payees are fixed by spend position across the two histories. Each incoming value of 12,345,678 units pays 12,344,678 to the designated payee and a public 1,000-unit fee. Each experimental transfer authorizes exactly one output.

The signed message fixes the research domain, chain, suite, immutable authenticated native funding checkpoint, ordered packed ring digest, fee, entire 1,701-byte output envelope and rounded tag. Ring digest and fixed-size columns are cached across verifications within each process. SHAKE in the proof transcript is still required. Computing the public fixture and admitting its columns is separately observable from the reported per-proof verification interval.

## Witness-free replay

The prove process takes two recovered wallet openings, two output blindings and the privately identified member positions. It emits four independently randomized proof frames, each comprising a 64-byte tag followed by the canonical hinted BLOOM proof. A verifier process reads only public information. It builds the common constraint template using a public dummy whose three private-opening vectors are zero. Every statement-dependent right-hand side is rebuilt from the public output value commitment, the fee and the rounded tag. The verifier never receives a real coin opening, its value or its position. Exact re-encoding also checks canonical proof bytes.

Within each test history, two valid proof frames give two distinct tags accepted in sequence. The other history supplies two fresh independently verified authorizations for the same spent notes going to different payees. Both reuse checks fail without changing the spent set. Public negative controls change the output ciphertext, the output commitment or the spend tag individually and require rejection. The public replay models tag-based admission at a fixed authenticated funding anchor. It does not implement a persistent transaction ledger or append newly received outputs to the ring.

## Scaling and scope

Use `packed_two prove|verify FIXTURE PROOF_DIRECTORY [K] [THREADS]` with a separate pre-created proof directory for each ring. K=0 is the 64-funded-input privacy correctness fixture. Increasing K to 1 through 6 creates 64×8^K positions in ordinary process memory, evenly placing the 64 funded rows among deterministic synthetic rows. K=6 allocates 8 GiB for the raw ring plus temporary working memory; the synthetic generator is public. At K>0 the number of positions measures verifier work, and does not establish an economic anonymity set. No payer-unlinkability theorem or 128-bit post-quantum bound follows from either test.

For public verification, supply only chain.pub, suite.pub, native-funding-root.pub, matrix.bin, ring.bin and the two outgoing envelopes out0.pub and out1.pub. The separate native funding replay can derive the input rows, checkpoint and matrices from the funding records under the test issuer assumptions. Wallet data, including positions and random tapes, should stay local. Each payee's restored opening is checked separately using its private wallet.
