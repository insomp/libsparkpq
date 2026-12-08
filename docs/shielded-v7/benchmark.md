# Measured shared-fold payment

One complete payment spent variable-amount FIRO, test USDC and test USDT notes using independently keyed A and B processes. The offline recipient recovered 1.22456789 FIRO, 123.456788 test USDC and 7.000013 test USDT. One atomic unit of test USDC went back to the sender, and the fee was 0.01 FIRO.

| Headers | Prior v6 proof body (B) | V7 proof body (B) | V7 serialized proof (B) | V7 frame (B) | Joint attempts | Cold signing (s) | Cold verification (s) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| [512](variable-funding-512.json) | 274,469 | 273,632 | 273,648 | 284,872 | 64 | 40.43 | 1.31 |
| [16,777,216](variable-funding-2p24.json) | 282,285 | 281,455 | 281,471 | 292,695 | 14 | 418.65 | 55.26 |

At 16,777,216 headers the serialized proof occupied **281,471 B (274.87 KiB)**, or **13.74 times** the 20 KiB target. The membership block occupied 197,768 B. The typed balance proof used 35,642 B, and the two signer responses used 24,010 B and 24,003 B. The terminal challenge adds 32 B and the four outer length prefixes add 16 B.

The fresh verifier consumed 134,217,728 role-pair columns in 1 first pass and performed 7 recursion levels. Signing made 14 joint attempts with 14 first passes in all. Each rejected terminal response discards the commitments of every participant. Sharing the set reduces verification work while prover retry cost depends on the sampled responses.

Cold signing and verification include rebuilding the synthetic population in their respective processes. Transfer drafting took a further 26.35 s. After building the population, verification took 31.71 s. Peak RSS was 2.35 GiB while signing and 2.33 GiB while verifying. Each input comes from the three wallet-issued notes. The other 16,777,213 distinct headers are deterministically constructed for the scale test. These runs used a shared Linux workspace on an AMD EPYC 9V74 80-Core Processor, with four population workers. Other build and test activity could overlap. One release trial per set size gives individual measurements.

The earlier [v6 full-payment record](../shielded-v6/scale-trials/variable-funding-2p24.json) measured a proof body of 282,285 B with the same payment amounts, a 147.67 s signing run, and 114.71 s fresh-process verification. Its reported proof-body size also excludes outer length fields. The size comparison uses full proofs from both suites. The smaller single-key, single-asset proof in Reuben’s reference implementation proves a different statement.

An [earlier full-scale trial](provisional-2p24.json) serialized 281,443 B and passed fresh verification. Its startup manifest read the transfer executable before linking finished and recorded the hash of an empty file. The table reports the repeat with the completed executable checked against the release manifest before invocation. Both raw records retain their original contents.
