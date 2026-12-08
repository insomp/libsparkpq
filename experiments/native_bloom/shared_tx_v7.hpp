#pragma once
#include "shielded_transfer_v6.hpp"

namespace sparkpq::shielded::v7::membership {
using namespace v6::transfer;
using Tags = std::array<Coeffs,3>;
using Refresh = std::array<Commitment,3>;
using Terminal = std::function<Seed(const Seed&)>;

// base must be the common authenticated ring constructed with zero refresh and
// the two public authorization keys. No fold result is supplied by a prover.
Bytes prove(const OfflineSuite&, const bloom::Ring& base, const Seed& headers,
            size_t count, const std::vector<FundedCoin>& real_notes,
            const Tags&, const Refresh&, const AuthKeys&, const Witnesses&,
            const Seed& intent, const Seed& coins, const Terminal& terminal);
bool verify(const OfflineSuite&, const bloom::Ring& base, const Seed& headers,
            size_t count, const Tags&, const Refresh&, const AuthKeys&,
            const Seed& intent, const Bytes& aggregate, const Seed& common, Seed& precommit);
} // namespace sparkpq::shielded::v7::membership
