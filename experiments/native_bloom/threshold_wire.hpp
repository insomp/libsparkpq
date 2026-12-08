#pragma once

#include "threshold_member.hpp"

namespace sparkpq::native_bloom::threshold::wire {

// One deposit buys one private redemption of the same denomination. The host
// authenticates predecessor state, checks the exit and consumes the note tag.
inline constexpr Amount fixed_principal = 100000000;
inline constexpr size_t envelope_bytes = 1413;
inline constexpr size_t encoded_coin_bytes = 4 + (4 * 2 * bloom::D + bloom::D) * 2 + envelope_bytes;
inline constexpr size_t approval_limit = 128 * 1024;
inline constexpr size_t spend_limit = member_proof_limit + 2 * approval_limit + 1024;

struct Context {
    Seed chain{};
    Seed previous_root{};
    std::vector<Seed> prevouts;
    Amount principal{};
    Amount fee{};
    Bytes destination;
};

struct Spend {
    Input input; // original canonical tracking tag, public amount commitment and membership proof
    AuthKeys auth_keys; // fresh approval keys, in the signing transcript's order
    std::array<Bytes, 2> approvals;
};

Seed setup_seed(const Seed& chain);
Opening refresh(const OfflineSuite&, Amount principal);
Bytes encode_context(const Context&);
Context decode_context(const Bytes&);
Bytes encode_coin(const FundedCoin&);
FundedCoin decode_coin(const Bytes&);
Bytes encode_spend(const Spend&);
Spend decode_spend(const Bytes&);

// Covers the complete public spend statement. The three proofs are excluded
// from their own message; verifiers check them over this same digest.
Seed intent_seed(const OfflineSuite&, const Context&, const std::vector<FundedCoin>&, const Spend&);
Bytes intent(const OfflineSuite&, const Context&, const std::vector<FundedCoin>&, const Spend&);
bool verify(const OfflineSuite&, const Context&, const std::vector<FundedCoin>&, const Spend&);

} // namespace sparkpq::native_bloom::threshold::wire
