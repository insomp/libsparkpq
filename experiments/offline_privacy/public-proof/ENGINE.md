# Four-note public proof experiment

The C++ implementation applies the three-party Boolean-circuit MPC-in-the-head construction of Giacomelli, Madsen and Orlandi to the independent-key four-leaf wallet relation in `privacy_relation.hpp`. It uses its own domain-separated SHAKE256 tapes, view commitments, Fiat–Shamir transcript and binary format. It has received no independent cryptographic or implementation review. [ZKBoo, USENIX Security 2016](https://eprint.iacr.org/2016/163)

## Run

Build with a C++20 GCC or Clang and OpenSSL 3.3 or newer. The benchmark used OpenSSL 3.5.9.

```sh
c++ -std=c++20 -O3 -Wall -Wextra -Wpedantic zkprove.cpp -lcrypto -o zkprove
./zkprove prove public.bin witness.bin proof.bin
./zkprove verify public.bin proof.bin
```

The verifier accepts only the supplied statement and proof. It requires the caller to supply the externally expected chain, authenticated ledger root, nullifier, withdrawal, fee and digest of the intended transaction. A separate stateful ledger must check whether the nullifier has already appeared. The laboratory command uses a caller-provided witness file. Generate test wallets and keep these files temporary.

## What is committed

The engine starts 219 independent repetitions. It generates fresh private input shares and three independent 32-byte tape seeds and 32-byte hiding salts per repetition using OpenSSL's private random generator. Coordinates 0 and 1 receive independent uniformly random byte strings and coordinate 2 receives their XOR with the full witness. The circuit uses 64-bit words to run parallel Boolean gates. Linear operations act locally. For an AND with party index i and cyclic neighbor j, its output share equals the XOR of x_i & y_i, x_i & y_j, x_j & y_i, and one fresh tape word from each party. Public constants are shared as (constant, 0, 0). The implementation uses 21,096 word-AND gates.

Each view commitment is a 48-byte SHAKE256 digest over its protocol domain, purpose, full public statement, round and party indices, private tape seed, hiding salt, input share, ordered AND output shares and all public-result shares for that party. Each fresh tape is a separate SHAKE256 expansion bound to the round, party and seed. The prover first fixes all commitments and all output shares in all rounds. A separate SHAKE256 domain absorbs the complete ordered first message, public wire, protocol tag, repetitions and fixed circuit-shape lengths. Its squeezed bits choose two cyclically adjacent parties per round. Each unbiased trit is sampled by discarding two-bit value 3.

The verifier checks that all three claimed output shares reconstruct the externally required output in every repetition. It checks both opened commitments, replays both parties' linear gates, recomputes the first opened party's ANDs using both opened tapes, takes the committed second party's AND outputs as neighbor data, and checks both recomputed public outputs. It consumes exactly the expected number of gates and bytes. Classical interactive challenge soundness (2/3)^219 corresponds to 128.11 bits for that guessing term alone. This does not establish 128-bit security after Fiat–Shamir, post-quantum privacy, resistance to compromised wallets, or performance beyond the four-note experiment.

## Proof encoding

Every length is implicit in the immutable circuit, output width, suite tag and round count. Each transmitted integer is little endian. The eight-byte suite header is the ASCII string SPQZK001. It is followed by 219 × 3 entries, ordered by round and then party, each containing a 48-byte view commitment and twelve 64-bit output shares. The final section opens the first and second challenged party in that order in each round. Each view contains a 32-byte seed, a 32-byte salt, a 1,413-byte private input share and 21,096 consecutive 64-bit nonlinear output shares. No private share is reused between repetitions. A privacy argument must analyze the information in these openings together with the Fiat–Shamir challenges. No claim of statistical or concrete computational privacy for the whole wallet follows from honest test runs.

The resulting four-note proof is exactly 74,661,926 bytes. The 193-byte public claim is external and includes the 48-byte nullifier. The size is deliberately a feasibility result for this uncompressed generic proof; trusted roots and public claims must be authenticated by the verifier's caller.
