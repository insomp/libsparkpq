#pragma once
#include "threshold_wire.hpp"

namespace sparkpq::native_bloom::threshold::packed_wire {
using Context = wire::Context;
inline constexpr Amount fixed_principal = wire::fixed_principal;
inline constexpr size_t envelope_bytes = wire::envelope_bytes;
inline constexpr size_t encoded_coin_bytes = wire::encoded_coin_bytes;
inline constexpr size_t joint_proof_limit = member_proof_limit + 2 * wire::approval_limit + 48;
inline constexpr size_t spend_limit = joint_proof_limit + 1024;

struct Spend {
    Input input;
    AuthKeys auth_keys;
    unsigned version{1};
};

struct Proof {
    unsigned version;
    Seed shared;
    std::array<Bytes, 3> bodies;  // Membership, first device, second device.
};

Seed setup_seed(const Seed& chain);
Opening refresh(const OfflineSuite&, Amount);
Bytes tag_bytes(const Coeffs&);
Coeffs unpack_tag(const Bytes&);

Bytes encode_context(const Context&);
Context decode_context(const Bytes&);
Bytes encode_coin(const FundedCoin&);
FundedCoin decode_coin(const Bytes&);
Bytes encode_proof(const Seed&, const std::array<Bytes, 3>&, unsigned version = 1);
Proof decode_proof(const Bytes&);
Bytes encode_spend(const Spend&);
Spend decode_spend(const Bytes&);

Seed intent_seed(const OfflineSuite&, const Context&, const std::vector<FundedCoin>&,
                 const Spend&, unsigned benchmark_k = 0, bool synthetic = false);
bool verify(const OfflineSuite&, const Context&, const std::vector<FundedCoin>&, const Spend&);
// Research size measurements use a separate statement from the host's funded pool.
bool verify_benchmark(const OfflineSuite&, const Context&, const std::vector<FundedCoin>&,
                      const Spend&, unsigned benchmark_k, bool synthetic = false);
}
