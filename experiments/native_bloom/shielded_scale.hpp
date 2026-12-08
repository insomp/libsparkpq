#pragma once
#include "shielded_member.hpp"
#include <memory>

namespace sparkpq::shielded::scale {
// Benchmark-only public deterministic population. Supplied ledger records
// occupy the prefix. All other headers are canonical and independently derived.
class Population {
public:
    Population(const member::OfflineSuite&, const std::vector<member::FundedCoin>&, unsigned k);
    size_t size() const;
    const member::Seed& digest() const;
    member::FundedCoin header(size_t) const;
    bloom::Ring ring(const member::Commitment&, const member::AuthKeys&) const;
private:
    struct Data;
    struct Source;
    std::shared_ptr<const Data> data_;
};
}
