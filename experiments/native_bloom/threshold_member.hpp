#pragma once

#include "offline.hpp"
#include <array>

namespace sparkpq::native_bloom::threshold {

using Policy = std::array<Coeffs, 3>;
using AuthKeys = std::array<Coeffs, 2>;

struct FundedCoin {
    Coin coin;
    Policy roles;
};

// The host authenticates this ordered cover against its funded ledger. Repeated
// pair columns are padding, never additional funded notes or anonymity members.
inline constexpr size_t max_funded_records = 10;
inline constexpr size_t member_proof_limit = 2 * 1024 * 1024;

struct MaskWitness {
    std::array<unsigned, 2> slots;
    std::array<Seed, 2> note_masks;
    std::array<Seed, 2> auth_masks;
};

Bytes sign_member(const OfflineSuite&, const std::vector<FundedCoin>&,
                  const SpendWitness&, const Input&, const AuthKeys&,
                  const MaskWitness&, const Bytes& message, const Seed& randomness);
bool verify_member(const OfflineSuite&, const std::vector<FundedCoin>&,
                   const Input&, const AuthKeys&, const Bytes& message);

}
