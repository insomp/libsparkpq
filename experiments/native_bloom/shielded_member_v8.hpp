#pragma once

#include "joint_challenge.hpp"
#include "shielded_member_v6.hpp"

namespace sparkpq::shielded::v8::membership {
using native_bloom::Bytes;
using native_bloom::Coeffs;
using native_bloom::OfflineSuite;
using native_bloom::Seed;
using native_bloom::threshold::AuthKeys;
using v6::FundedCoin;
using v6::member::Witness;
using v6::values::Commitment;
using bloom::joint::detail::Terminal;

// The v8 intent commits to the ordered outputs, fee, policy keys, source root
// and outpoint. Membership also binds the hidden input to its refreshed value,
// public nullifier and the two distinct roles under the original note rules.
inline Seed member_intent(const Seed& intent) {
    constexpr std::string_view domain = "SparkPQ/shielded/v8/single-funded-input";
    Bytes bytes(domain.begin(), domain.end());
    bytes.insert(bytes.end(), intent.begin(), intent.end());
    Seed result{};
    bloom::Shake256(bytes).squeeze(result);
    return result;
}

inline Bytes prove(const OfflineSuite& suite, const bloom::Ring& ring, const Seed& headers,
                   size_t count, const FundedCoin& selected, const Coeffs& nullifier,
                   const Commitment& refreshed, const AuthKeys& auth, const Witness& witness,
                   const Seed& intent, const Seed& coins, const Terminal& terminal) {
    return bloom::joint::detail::prove_with_challenge(terminal, [&] {
        return v6::member::sign_ring(suite, ring, headers, count, selected, nullifier,
                                    refreshed, auth, witness, member_intent(intent), coins);
    }, true);
}

// Reconstruct the membership precommit for the enclosing AND proof. The
// enclosing verifier must hash this together with the balance and both signer
// precommits and compare the result with common before accepting the transfer.
inline bool verify(const OfflineSuite& suite, const bloom::Ring& ring, const Seed& headers,
                   size_t count, const Coeffs& nullifier, const Commitment& refreshed,
                   const AuthKeys& auth, const Seed& intent, const Bytes& response,
                   const Seed& common, Seed& precommit) {
    return bloom::joint::detail::verify_with_challenge(common, precommit, [&] {
        return v6::member::verify_ring(suite, ring, headers, count, nullifier, refreshed,
                                      auth, member_intent(intent), response);
    }, true);
}
} // namespace sparkpq::shielded::v8::membership
