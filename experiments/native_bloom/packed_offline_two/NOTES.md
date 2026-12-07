# Funding and offline wallet inputs for the packed rank-8 experiment

The research adapter uses the pinned native offline-v2 wallet and its native funded-mint proof. It exchanges canonical rows and short witnesses with the separate packed prover. The existing wallet's spending route still calls the offline-v2 SHAKE circuit. Only the research driver dispatches to the packed verifier.

The wallet publishes one noninteractive receiving address. Two fresh payer processes obtain the same address bytes and independently produce ML-KEM-768, AES-GCM and a native mint value proof. Each keeps a 108-byte private random tape, restarts, and regenerates the entire public mint bytes. The recipient wallet object is restored only after all 64 single-output mints are admitted. It recovers exactly its two intended encrypted notes and checks both one-time public keys, values and commitment openings. The other 62 equally funded notes go to 62 separately sampled public addresses. All 64 positions use the same honest issuer-validated native mint shape. The two positions are uniformly sampled without replacement for each run. All money is synthetic and the native host funding context is an assumption.

Each slot sends one fresh private output to an independently generated payee address. The input value is 12,345,678, the public fee is 1,000 and the payee's output is 12,344,678. The native wallet validates its authenticated-encryption envelope and its recovered spend witness. The matching slot's destination data are fixed across the two counterfactual orderings. This fixture does not hide the arithmetic of a one-output payment from a sender who already knows the funded input amount.

## Reproduce the wallet stage

Build the native libraries at df4f670738000db55d24d949bcb6371dedebcb04 with liboqs ML-KEM-768. The compile-time include two_notes.cpp is the native regression in commit 6232a9d72529d7263360b24cd28fa3cd1119f577. Use its helper to obtain the two native static libraries, liboqs, and generated upstream headers; the native helper prints its build directory. The combined kit can orchestrate these steps.

~~~sh
bash build_notes.sh "$NATIVE_SOURCE" "$NATIVE_EXPERIMENT_BUILD" "$LIBOQS_A" "$TWO_NOTE_SOURCE" /tmp/native-notes
/tmp/native-notes make /tmp/new-private-research-dir
/tmp/native-notes public-check /tmp/new-private-research-dir
/tmp/native-notes check /tmp/new-private-research-dir /tmp/new-private-research-dir/out0.pub /tmp/new-private-research-dir/out1.pub
~~~

The make command requires a new directory and restricts permissions. The check command can accept the two exact destination envelopes recovered from the admitted packed spend transcript in chronological order. It verifies both payees' on-chain amounts, encryptions, ownership keys and commitment openings. It rejects the other payee's output.

## Public replay and the trust boundary

For a fresh wallet-free replay, copy only chain.pub, suite.pub, matrix.bin, funding.public, native-funding-root.pub and ring.bin into an empty directory, then run public-check there. Starting from the empty state it checks all 64 native mint wires with the public proof verifier, enforces distinct single-use fixture credit identifiers, recomputes the funding checkpoint, and compares every header row with the resulting admitted ledger. Credit authenticity and attachment to a chosen chain are host assumptions. A self-supplied checkpoint cannot establish external chain acceptance.

Independent public matrices are obtained from the pinned native suite at the public chain and suite seeds by probing the public linear functions on basis polynomials. Their 17,536 bytes are two rows of 56 ownership/mask polynomials followed by one value polynomial G and 24 value-blinding polynomials H. The domain for deriving the rank-8 hidden tag key is defined by the packed companion proof. The 64-member ring input file contains the 384-byte key and value commitment of each admitted note. The packed prover's admission step derives its fourth row once. An outgoing native envelope contains a 384-byte header followed by a 1,317-byte encrypted wallet note. Binding that entire envelope in the packed signature message prevents replacing a payee's encrypted note after signing.

The payers' private tapes, selected positions, payee seeds and witness exports are disposable inputs. The conformance test tracks tag equality across alternative histories for repeat-spend checks. A real on-chain observer would receive a single history. A successful test does not prove hidden spend assignment against malicious payers with related observations or a 128-bit post-quantum advantage bound.
