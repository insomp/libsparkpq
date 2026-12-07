# BLOOM-U phase 1: single-input membership and value proof

**Unaudited, research only. Known sender-linkage failure. No Firo activation, no real funds.**

This opt-in standalone interface reuses the native BLOOM recursive selector, signed binary witness, commitments and linear constraint batches. It does not change LabPool, wallet, transaction serialization or consensus. The public tag remains the old linear B*s, deliberately, so the old sender attack is not fixed. The experimental dimensions, commitment binding, proof soundness and QROM security remain unvalidated.

For one input, zero or one confidential output, and a public amount (fee plus transparent exits), let the witness be [ownership | amount-opening/range bits for input | amount-opening/range bits for output if any | four signed carry planes]. The membership ring is (P_j,C_j,0), with the same padding convention as existing four-row augmented columns: two key rows, one commitment row, one zero row. Only the selected input commitment is constrained by the membership proof; the output commitment, both ranges and exact conservation are enforced by the already-existing extra coefficient relation. The input amount bits occur once. No refreshed input commitment, no independent value transcript. The verifier derives all matrices/constraints from trusted suite and public statement, never from the proof. A domain-separated transcript binds ordered full ring records, public tag, outputs, public amount and caller context. Caller must bind the chain ID and complete transaction details; the benchmark uses fixture context only.

Offline suite (56 ownership polynomials): baseline witness polynomials for 1-in/1-out = 105+58=163; unified = 56+58=114, before selectors. For 1-in/0-out: baseline=105+31=136; unified=56+31=87. Invoice suite (16 ownership polynomials): baseline 123 vs 74, or 96 vs 47. This is a structural estimate, not serialized bytes. Two private outputs exceed current 128-polynomial offline-suite cap and are intentionally unsupported. Multiple independent input selectors and compact nonlinear nullifier are future work. The tests use synthetic decoys and deterministic fixture seeds, never production randomness. Baseline authorization bytes = proof bytes + 256-byte tag + 128-byte refreshed commitment; unified = proof bytes + 256-byte tag, excluding framing and other transaction fields. Timing includes wrapper and ring construction; results are not complete secure spend proofs.

Build using existing native experiment flags and pinned upstream source. Run:
```
build/experiments/native_bloom/sparkpq_bloom_unified_bench 0
build/experiments/native_bloom/sparkpq_bloom_unified_bench 1
build/experiments/native_bloom/sparkpq_bloom_unified_bench 2
```
Depths 0,1,2 cover 64,512,4096 synthetic members. The workflow repeats the comparison three times and uploads raw CSV and hardware metadata. Tests attempt fee, context, tag, output, ordered ring, corrupted/truncated proof and legacy transcript tampering, and reject an unbalanced witness. They are not evidence of cryptographic security. No results are asserted until the actual build and tests run. Upstream is not bundled; source manifest mismatch fails closed.

Next: select and prove a compact nonlinear nullifier in the same committed witness; validate lattice binding and parameter dimensions; then support multiple selectors and output count. No performance target is asserted as achieved.
