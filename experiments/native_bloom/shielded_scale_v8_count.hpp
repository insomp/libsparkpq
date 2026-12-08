#pragma once

#include <bloom/arith.h>
#include <cstdint>
#include <memory>
#include <utility>

namespace sparkpq::shielded::v8::scale {

// Benchmark-only observer. Like the Population object, the measurement must
// outlive any local ring returned by wrap(). Only a completed source pass is
// counted, including its actual number of logical role-pair columns.
struct Measurement {
    uint64_t first_passes{};
    uint64_t first_columns{};

    bloom::Ring wrap(bloom::Ring ring) {
        if (ring.source)
            ring.source = std::make_shared<Source>(std::move(ring.source), *this);
        return ring;
    }

private:
    class Source final : public bloom::RingSource {
    public:
        Source(std::shared_ptr<const bloom::RingSource> inner, Measurement& counts)
            : inner_(std::move(inner)), counts_(counts) {}
        size_t columns() const override { return inner_->columns(); }
        std::vector<uint16_t> first_fold(std::span<const uint16_t> challenge) const override {
            auto result = inner_->first_fold(challenge);
            ++counts_.first_passes;
            counts_.first_columns += columns();
            return result;
        }
    private:
        std::shared_ptr<const bloom::RingSource> inner_;
        Measurement& counts_;
    };
};
}
