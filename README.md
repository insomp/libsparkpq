# libsparkpq — Spark PQ protocol research

[One-input two-signer payments with fees in FIRO, test USDC or test USDT](docs/shielded-v8/README.md)

[Shared-fold two-signer payment and full proof benchmarks](docs/shielded-v7/README.md)

[Variable-amount FIRO, test USDC and test USDT payments with two of three signers](docs/shielded-v6/README.md)

[Research paper comparing the v6, v7 and v8 payment experiments](docs/shielded-v8/paper.pdf)

[Previous three-asset suite and two-signer benchmark](docs/shielded-three-assets/README.md)

[Packed Module-LWR tags, two-device joint proof and measured spend sizes](docs/packed-joint/README.md)

The current shielded suite supports user-chosen funding and transfer amounts for each of the three assets. The earlier threshold-funded experiment used fixed denominations. Two senders can pay one reusable offline address. Different pairs can approve different receipts, and an alternate pair spending the same receipt produces the same public tag. The default C++20 library builds a separate research scaffold without an active signer. The experimental suite is for research and isolated regtest use.

[Funded benchmark and scope](docs/threshold-funded/local-results.md) · [IEEE-format discussion paper](docs/threshold-funded/funded-threshold.pdf) · [Two-node Firo experiment and manual RPCs](https://github.com/insomp/firopq/blob/research/joint-assets-threshold/docs/PRIVATE_THRESHOLD_REGTEST.md)

## Source and scope

The supplied abstract, *Linkable Ring Signatures from Bimodal Lattice One-Out-of-Many Proofs*, by Mikerah Quintyne-Collins, Freeman Slaughter and Reuben Yap, describes a binary secret `s`, public matrix `B`, deterministic tag `u = B s mod p`, and a single membership-and-tag proof. It describes a non-sign-invariant membership relation and a commitment to per-signature sign parity preserving bimodal rejection sampling. It states reductions to Module-SIS, knapsack Module-LWE on `[A; B]`, and Extended-MLWE **in the classical random-oracle model**. Its estimates are for **classical 128-bit security**, not a validated quantum security level. The full algorithms and parameters were not available for this work.

| Abstract's estimate | Value |
|---|---:|
| Ring size 64 | 14.3 KiB signature |
| Ring size 2^24 (16,777,216) | 17.4 KiB signature |
| Public keys and tags | 256 bytes each |
| Additional linkability cost | About 1 KiB per signature |

These are the authors' estimates, not results from this library. A 256-byte public key times 2^24 ring members is 4 GiB of raw keys; proof size alone does not imply acceptable node time, memory, network bandwidth or DoS cost.

## What is implemented

- Reference arithmetic for `B*s mod p` with externally supplied matrices and binary coefficients, plus an explicitly hypothetical `A*s` public-key map. The chosen illustrative ring is `Z_p[X]/(X^d+1)` for power-of-two `d` (`d=1` gives scalar modular arithmetic). The abstract does not establish this exact representation or key derivation.
- Strict shape/size checks; canonical reference coefficient encoding; bounded research signature-envelope parser; ordered, non-owning ring views; streaming, length-delimited statement encoding with parameter and chain identifiers.
- A C++ `ProofBackend` interface and `Engine` orchestration: binary witness checks, canonical key/tag validation delegated to the provider, sign/verify result codes, fail-closed backend handling and typed verified tags. A link comparison is possible only with tags emitted after the injected provider reports proof validity.
- Reproducible synthetic tests of arithmetic, parser, error paths and API plumbing. The test-only provider is deliberately forgeable and is compiled **only** into the test executable. No actual LRS proof generation/verification, anonymity, unforgeability, or post-quantum security is demonstrated.

## Build and run

On Linux/macOS with a C++20 compiler and CMake 3.16+ (with a compiler that supports `std::span`):

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DSPARKPQ_BUILD_TESTS=ON -DSPARKPQ_BUILD_EXAMPLES=ON
cmake --build build --config Release -j
ctest --test-dir build -C Release --output-on-failure
./build/sparkpq_demo
```

For a standalone static library only:

```sh
cmake -S . -B build-lib -DCMAKE_BUILD_TYPE=Release
cmake --build build-lib --config Release
```

For GCC/Clang with AddressSanitizer and UndefinedBehaviorSanitizer:

```sh
cmake -S . -B build-sanitized -DCMAKE_BUILD_TYPE=Debug \
  -DSPARKPQ_BUILD_TESTS=ON -DSPARKPQ_SANITIZERS=ON
cmake --build build-sanitized -j
ctest --test-dir build-sanitized --output-on-failure
```

## Example: reference tag calculation (tiny insecure numbers)

```cpp
#include <sparkpq/reference.hpp>
using namespace sparkpq;

const reference::Matrix B({17, 1, 2, 3}, {2, 3, 5, 7, 11, 13});
const Bytes s{1, 0, 1};
const auto u = reference::derive_tag(B, s); // [7, 3]
```

## Future provider usage (not functional until a real backend exists)

```cpp
#include <sparkpq/protocol.hpp>

// These must come from a reviewed, fixed protocol suite and trusted chain state.
// sparkpq::Profile profile = ...;
// sparkpq::Id chain_id = ...;
// std::shared_ptr<const sparkpq::ProofBackend> bloom_lrs = ...;
// sparkpq::Engine engine(profile, chain_id, bloom_lrs);
// auto result = engine.sign({ordered_ring_bytes}, spend_digest, index, binary_secret);
// if (result.status != sparkpq::Status::Ok) { /* stop; never broadcast */ }
// auto checked = engine.verify({ordered_ring_bytes}, spend_digest, *result.signature);
// if (checked.status != sparkpq::Status::Ok || !checked.tag) { /* reject */ }
// The caller must atomically check and update the chain's canonical spent-tag state.
```

The actual backend must implement the paper's exact algorithms. The `Engine` is not a substitute for a cryptographic verifier: it trusts the supplied backend completely. For the prototype, the same secret in the same parameter/chain namespace links across different rings and messages only when a correct backend provides a valid tag. Changing namespaces, parameters, or `B` may change how spent tags are represented. Prevent double-spending across migrations with a specified consensus policy, not just the research `linked()` helper.

## Project layout

```text
include/sparkpq/reference.hpp  Reference matrix arithmetic and coefficients
include/sparkpq/protocol.hpp   Public API, profile, statement, proof backend
src/reference.cpp             Reference math
src/protocol.cpp              Framing, engine and link comparison
examples/demo.cpp             Toy tag example and disabled signer
tests/test_main.cpp           Synthetic tests; mock backend only
integration/                  Parent CMake integration smoke test
docs/PROTOCOL.md              What is known vs what is still required
docs/FIRO_INTEGRATION.md      Proposed integration and consensus review plan
docs/TEST_REPORT.md           Actual local test results
.github/workflows/ci.yml      Suggested CI
```

See [protocol notes](docs/PROTOCOL.md) and [Firo integration](docs/FIRO_INTEGRATION.md) before development. The public API and all byte encodings are experimental and intentionally versioned separately from Firo's consensus formats.

## References

1. User-supplied image of the LRS abstract, title and authors as above. The full LRS paper was not obtained; do not treat the original BLOOM paper as its replacement.
2. Vadim Lyubashevsky and Ngoc Khanh Nguyen, *BLOOM: Bimodal Lattice One-Out-of-Many Proofs and Applications*, IACR ePrint 2022/1307: https://eprint.iacr.org/2022/1307
3. Firo source (master, public pages inspected, not cloned): https://github.com/firoorg/firo ; https://github.com/firoorg/firo/blob/master/src/CMakeLists.txt ; https://github.com/firoorg/firo/blob/master/src/libspark/spend_transaction.h
4. Firo's public research discussion, July 23, 2026: https://forum.firo.org/t/firo-post-quantum/2935/17
5. Firo research overview: https://firo.org/about/research/

## License

MIT, chosen to align with Firo's repository license. The code is newly written research scaffolding; no upstream Firo source or paper implementation is bundled. Confirm licensing for any future third-party BLOOM implementation before inclusion.

## Arbitrary-amount Spark PQ

See [PQ_OPERATIONS.md](docs/PQ_OPERATIONS.md). The denomination pool has been removed from this branch. The confidential transaction laboratory has no public per-coin amount field, and requires both the exact BLOOM LRS and linked post-quantum value verifier. Neither actual provider is supplied.

## Shared-selector value proof experiment

See [SHARED_SELECTOR.md](docs/SHARED_SELECTOR.md) and `experiments/linked_value/`. The independent proof reference implements the amount and selector-opening relation only; it is not another LRS and cannot authorize spending. The C++ model requires a selector-aware BLOOM verifier. Toy commitment parameters and experimental proof size are not suitable for deployment.

### Joint assets and threshold-policy research

See [the joint asset and authorization laboratory](docs/joint-asset-lab/README.md) for native and hinted proof measurements, public verifier tests, and the limitations of the current standalone component.
