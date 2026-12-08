#include "common_ring_v7.hpp"
#include "shielded_scale_v6.hpp"
#include <bloom/shake.h>
#include <iostream>
#include <memory>
#include <stdexcept>

namespace v6 = sparkpq::shielded::v6;
using sparkpq::shielded::v7::CommonFold;
using v6::member::AuthKeys;
using v6::member::OfflineSuite;
using v6::member::Seed;

namespace {

void check(bool ok, const char* why) {
    if (!ok) throw std::runtime_error(why);
}

class CountingSource final : public bloom::RingSource {
public:
    explicit CountingSource(std::shared_ptr<const bloom::RingSource> source) : source_(std::move(source)) {}
    size_t columns() const override { return source_->columns(); }
    std::vector<uint16_t> first_fold(std::span<const uint16_t> phi) const override {
        ++calls;
        return source_->first_fold(phi);
    }
    mutable size_t calls{};
private:
    std::shared_ptr<const bloom::RingSource> source_;
};

v6::FundedCoin input(const OfflineSuite& suite) {
    v6::FundedCoin result;
    const v6::member::SpendKey spending{0x17};
    const v6::member::NullifierKey nk{0xa1};
    const v6::member::Diversifier div{0x41};
    const v6::values::Blind blind{0xbf};
    const auto addr = v6::member::address_image(suite, v6::member::master_image(suite, spending, nk), div);
    result.coin.key = v6::member::note_image(suite, addr, blind);
    const auto committed = v6::values::commit({2, 7'000'013, blind});
    for (size_t j = 0; j < result.coin.commitment.size(); ++j)
        result.coin.commitment[j] = uint32_t(committed[2*j]) + (uint32_t(committed[2*j+1]) << 8);
    for (size_t i = 0; i < result.roles.size(); ++i)
        result.roles[i] = suite.master(Seed{uint8_t(101 + i)}).pk;
    return result;
}

void compare(const OfflineSuite& suite, unsigned depth, bool stream,
             const CommonFold::Refresh& fresh, const AuthKeys& auth) {
    const auto prefix = input(suite);
    const v6::scale::Population population(suite, {prefix}, depth);
    std::vector<v6::FundedCoin> ledger;
    for (size_t j = 0; j < population.size(); ++j) ledger.push_back(population.header(j));
    auto canonical = stream ? population.ring({}, auth) : v6::member::ring(ledger, {}, auth);
    std::shared_ptr<CountingSource> counter;
    if (canonical.source) {
        counter = std::make_shared<CountingSource>(canonical.source);
        canonical.source = counter;
    }

    std::array<bloom::Ring, CommonFold::inputs> independent;
    for (size_t i = 0; i < independent.size(); ++i)
        independent[i] = v6::member::ring(ledger, fresh[i], auth);
    sparkpq::shielded::v7::FoldMeasurement observed;
    CommonFold shared(canonical, fresh);
    if (!depth) {
        for (size_t i = 0; i < independent.size(); ++i)
            check(shared.direct_ring(i).coeffs == independent[i].coeffs, "direct ring mismatch");
        check(observed.first_passes == 0 && observed.levels == 0 && observed.first_columns == 0,
              "base case performed a fold");
        return;
    }

    bloom::Shake128 rng(Seed{0xe1});
    for (unsigned level = 0; level < depth; ++level) {
        const size_t width = independent[0].nd;
        std::vector<uint16_t> phi(8 * width);
        for (auto& v : phi) v = rng.uniform_mod(bloom::P);
        shared.advance(phi);
        for (size_t i = 0; i < independent.size(); ++i) {
            auto& ring = independent[i];
            ring.coeffs = bloom::fold_step(phi, ring.coeffs, width);
            ring.nd = bloom::D;
            check(ring.size() == shared.columns(), "shared fold column count");
            for (size_t j = 0; j < ring.size(); ++j) {
                const auto opened = shared.column(i, j);
                check(std::equal(opened.begin(), opened.end(), ring.coeffs.begin()+j*bloom::D),
                      "shared fold differs from an independent dense input");
            }
            if (level + 1 == depth)
                check(shared.final_table(i) == ring.coeffs, "final membership table mismatch");
        }
    }
    check(!stream || (counter && counter->calls == 1), "incorrect number of shared source passes");
    check(observed.first_passes == 1 && observed.levels == depth && observed.first_columns == canonical.size(),
          "incorrect common fold counters");
}
}

int main() {
    const OfflineSuite suite(Seed{0x25});
    const AuthKeys auth{suite.master(Seed{0xa}).pk, suite.master(Seed{0x16}).pk};
    const CommonFold::Refresh fresh{
        v6::values::commit({0, 123'456'789, {0xaa}}),
        v6::values::commit({1, 123'456'789, {0xbc}}),
        v6::values::commit({2, 7'000'013, {0xde}})
    };
    compare(suite, 0, false, fresh, auth);
    compare(suite, 1, false, fresh, auth);
    compare(suite, 2, true, fresh, auth);
    std::cout << "Checked 64-column base case, dense consensus folding, all three refreshed matrices "
                 "through both levels at 512 headers, and one shared source pass.\n";
}
