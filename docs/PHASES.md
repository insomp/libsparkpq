# Phase 1–3 research implementation status

This branch advances the infrastructure for all three phases, not the complete cryptographic protocol. All new formats are research-only. No Firo node or real funds may use them.

## Phase 1 — exact LRS

The complete Quintyne-Collins/Slaughter/Yap specification is still required. Original BLOOM (IACR 2022/1307) is not the linkable extension. No guessed KeyGen, sampler, parity proof, challenge, parameters, or proof verification is implemented. Existing Engine remains fail-closed without a trusted backend. `sparkpq_ring_scan` measures synthetic statement streaming at the roadmap ring sizes, subject to an explicit allocation budget (default 64 MiB). It does not measure proving, verification, or security. Use `-DSPARKPQ_BUILD_BENCHMARKS=ON`; run `sparkpq_ring_scan 67108864`. Larger sizes are skipped by default, including the 4 GiB ring.

## Phase 2 — private transaction infrastructure

`research.hpp` provides bounded transaction-message framing, trusted canonical cover-set resolution, and a mandatory monetary verifier. A message binds chain, fixed profile, version, fee, ordered anchors/tags and output payloads; it excludes LRS and balance proof bytes to avoid circularity. The wallet must derive all tags before signing. Each LRS is verified by Engine; the monetary provider must verify same-input linkage, commitments, range, balance, fee and output validity using the same context. Neither provider is supplied in the library. No amount commitments, addressing, encryption, wallet recovery or actual private transfer is implemented. No decoder or P2P surface is introduced. Limits are research-only and bound in-memory message/field/ring sizes, block ring bytes, transaction count and retained tags/history, not actual cryptographic work.

## Phase 3 — migration and activation infrastructure

An in-memory laboratory ledger stages verified tags before updating the tip, rejects duplicate tags within/across blocks and across cover sets, and rolls them back on exact-tip disconnect. It has a single immutable profile and chain, explicit regtest-only opt-in and activation height. Mainnet/testnet are unconditionally disabled. Caller must supply authenticated block IDs, canonical chain state and providers; this is not consensus, persistent storage, a mempool, or a migration scheme. History exhaustion stops further connects rather than silently pruning undo. It is single-threaded and requires external synchronization. No trusted test provider is installed in the library; deliberately forgeable test doubles exist only inside tests.

Remaining gates: exact paper and independent vectors; actual cryptographic backend and full private-transaction design; deterministic cross-platform verification, fuzzing and independent audits; atomic persistent state, chain integration, migration/turnstile, reorg/IBD and mempool rules; reviewed activation plan. No release or testnet/mainnet activation is authorized by this branch.
