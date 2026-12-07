# Spark PQ offline-address privacy

Read [the research findings](FINDINGS.md) for the results on the pinned FiroPQ implementation and the independent-key comparison. The comparison is a standalone experiment.

| Directory | Contents |
|---|---|
| native-controls | Three restored native wallets, 65 equal-value payments and three full spends on the pinned FiroPQ offline-v2 suite |
| reference | ML-KEM, AES-GCM, SHA3 and KMAC wallet with independent incoming, spending and nullifier secrets, process-isolated role controls and a local witness checker |
| public-proof | Public prover and verifier for a four-note tree, plus fixture generation, three real proof replays and a script for checking a saved proof |
| model | Separate conditional classical arguments for recipient hiding at mint and payer-to-nullifier unlinkability at spend |
| mask | Ideal-distribution derivation and arithmetic checks for the existing two-row FiroPQ coin key |

## Reproduce the independent-key experiment

Use Python 3.11 or later with the cryptography package, a C compiler, a C++20 compiler and OpenSSL 3.5 with development headers.

```sh
bash reference/run.sh
python3 model/ideal_tag_game.py
python3 mask/check.py
cd public-proof
c++ -std=c++20 -O3 -Wall -Wextra -Wpedantic zkprove.cpp -lcrypto -o zkprove
c++ -std=c++20 -O2 check_clear.cpp -o check_clear
python3 check_positions.py ../reference ./check_clear
python3 fixture/reproduce_family.py ./zkprove ../reference fresh-offline-run
python3 fixture/replay.py ./zkprove fresh-offline-run/public
```

Each run uses fresh wallet and proof randomness. The family driver retains a representative public proof, its statement, all four unlabeled public mint records and a replay log. To verify the archived sample, extract the companion public replay archive and pass the resulting directory containing proof.bin, public.bin and public_fixture.json to fixture/replay.py. The driver reconstructs the ledger root and the payment intent before launching the verifier.

See [the native conformance instructions](native-controls/README.md) for the pre-existing FiroPQ suite and [the proof format](public-proof/ENGINE.md) for the four-note comparison.
