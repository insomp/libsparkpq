#pragma once

#include "shielded_member_v6.hpp"
#include <memory>

namespace sparkpq::shielded::v6::scale {

// Public structured cover for the large-population benchmark. The prefix comes
// from wallet issuance and the remaining canonical headers are deterministic.
class Population {
public:
    Population(const native_bloom::OfflineSuite&, const std::vector<FundedCoin>&, unsigned depth);
    size_t size() const;
    const Seed& digest() const;
    FundedCoin header(size_t index) const;
    bloom::Ring ring(const values::Commitment&, const native_bloom::threshold::AuthKeys&) const;
private:
    struct Data;
    struct Source;
    std::shared_ptr<const Data> data_;
};

}
