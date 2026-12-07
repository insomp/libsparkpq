# Proposed Firo integration — research only

This is a proposal, not a patch applied to upstream Firo. The public `master` source was inspected via GitHub's indexed pages/raw headers. A local checkout and an end-to-end Firo build were not possible because the execution environment cannot resolve github.com. Pin a specific upstream commit and verify file/target names before applying any change.

## Repository boundaries

| Existing Firo component | Future research counterpart / change |
|---|---|
| `src/libspark/params.h` (elliptic-curve params) | Keep intact. Add independently reviewed PQ parameters in `src/libsparkpq/` |
| `src/libspark/keys.*`, `coin.*` | Define independent PQ coin/key/address types, wallet derivation and storage |
| `src/libspark/grootle.*` | Add a new lattice-based LRS provider; not a drop-in replacement for existing proof semantics |
| `src/libspark/spend_transaction.h` (`SpendTransaction`, `CoverSetProvider`, `getUsedLTags`, verify methods) | Design separate PQ spend and cover-set interfaces. Existing link tags are group elements; do not reinterpret them as PQ byte strings. |
| `src/spark/primitives.cpp`, `state.cpp` | Future consensus and spent-tag state changes only after full protocol and migration review |
| `src/validation.cpp`, mempool and wallet code | Versioned validation/activation, reorg handling, transaction creation and wallet scanning, after review |
| `src/CMakeLists.txt` (`firo_node`, current Spark files) | Add a separate opt-in research build, not a production-node dependency |

Firo's current Spark header includes a cover-set provider and multiple transaction verification entry points. Preserve existing legacy historical validation, not only the latest transaction path. Do not mix old and PQ tags or serializations. Existing `src/bloom.cpp` is not the lattice BLOOM protocol.

## Phase 0: compile the scaffold outside consensus

Copy this directory as `firo/src/libsparkpq/` on a dedicated research branch. The static library's public includes are `sparkpq/reference.hpp` and `sparkpq/protocol.hpp`. For an opt-in developer-only build, a possible addition to Firo's `src/CMakeLists.txt` is:

```cmake
option(BUILD_SPARKPQ_RESEARCH "Compile isolated Spark PQ research scaffold" OFF)
if(BUILD_SPARKPQ_RESEARCH)
  set(SPARKPQ_BUILD_TESTS ON CACHE BOOL "Build isolated PQ tests")
  add_subdirectory(libsparkpq EXCLUDE_FROM_ALL)
endif()
```

Configure Firo with its normal dependency toolchain and `-DBUILD_SPARKPQ_RESEARCH=ON`; explicitly build `sparkpq_tests` and run the binary. With `EXCLUDE_FROM_ALL`, the production executable does not depend on the research library and it does not enter the default build. Test registration in the parent CTest tree may need adaptation. Do not add `target_link_libraries(firo_node ... sparkpq)` yet.

The separate `integration/` CMake project verifies that a host can include the library and link it by target `sparkpq::sparkpq`. This is not a Firo node build.

## Phase 1: exact implementation

Obtain the paper's complete pseudocode and known-answer tests. Freeze parameter, transcript and encoding specifications in consultation with the authors. Implement a dedicated real backend for the proof, along with secure key generation, public matrix expansion, constant-time sampler and arithmetic. Use independent verifier implementations/reference vectors to check serialization, tag calculation, proof completeness, soundness conditions and failure paths. Prove exact message/chain/ring/tag binding with the real proof; tests using the mock do not establish it.

Use separate consensus and wallet resource benchmarks: 64, 1,024, 65,536, 1,048,576 and 16,777,216 members where feasible. Measure proof bytes, tag bytes, proving/verification time, peak resident memory, input ring storage, validation cost per block, malformed-proof worst cases and synchronization/reorg costs. Implement a scalable cover-set provider and batching only if the formal proof supports those optimizations. Design explicit consensus limits and cost accounting before opening any P2P entry points.

## Phase 2: full private-transaction protocol

The LRS primitive alone cannot replace Lelantus Spark. Agree on a PQ coin/output commitment scheme and value/range/balance proofs that prevent inflation. Specify recipient privacy, noninteractive addressing, incoming/outgoing view keys, scanning, note encryption/KEM and authenticated encryption, wallet backup and key recovery, fee/output binding, aggregation if supported, and privacy properties of the resulting transaction. Audit all remaining discrete-logarithm dependencies, including any transaction authorization, signature, commitment and encryption components. Consensus-level PQ migration may also need to address transparent signatures and other chain features independently; a PQ private-spend proof is not a fully PQ blockchain.

Proposed validation pipeline (conceptual; not implemented here):

```text
Activation and version checks
  -> bounded canonical spend decode (locally pinned params)
  -> resolve ordered cover set from canonical chain state / commitment
  -> construct canonical spend message and verify one LRS per input or
     an approved aggregate proof
  -> validate output/range/value/balance proofs and all transaction rules
  -> detect repeated canonical tags within transaction and block
  -> check mempool/chain spent-tag namespace
  -> atomically update UTXO/PQ state and spent-tag index at block connect
```

The spend message must commit to the version, network, cover-set commitment/anchor, input context, outputs, fees, and applicable extension data according to a non-circular signing-hash specification. Never derive a spent-tag namespace from a ring, txid or message; the same spend secret must link across permitted rings and messages. A profile ID identifies a cryptographic suite, not necessarily a lifetime nullifier namespace: define cross-version linkage and migration explicitly whenever `B`, tags, encoding, or witness derivation change. Preserve state across restarts, roll back atomically on disconnect, re-check mempool conflicts, and handle IBD, reorgs, pruning, and mixed legacy/PQ transactions. No ledger state updates are performed by `libsparkpq` itself.

## Phase 3: security, migration, and activation gates

- Independent cryptographic review of the complete protocol, concrete quantum security and QROM properties; implement security fixes and confirm reproducible known-answer vectors.
- Code audit of constant-time operations, RNG, memory handling, parser, serialization and consensus invariants; fuzzing and cross-platform deterministic verification (including compiler/architecture differences).
- Migration/turnstile plan for legacy funds, treatment of old serials and historical validation, rollback policy, and network-specific versioned activation. A new protocol cannot retroactively protect previously published classical artifacts.
- Regtest with adversarial invalid proof, inflation, replay, duplicate tags across rings, ring reorder, conflicting spends, reorg, wallet recovery, and resource-exhaustion tests. Then separate testnet and audited activation plan, not automatic deployment.

**Current gate:** exact LRS paper, secure implementation, audits and consensus design are missing. No Firo source was changed and the scaffold must not be used as a consensus verifier.
