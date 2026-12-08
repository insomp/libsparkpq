#pragma once

#include <bloom/arith.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace sparkpq::shielded::v7 {

// Optional local benchmark counters. Only the thread driving the transcript
// records a level; worker threads computing parts of that level do not.
class FoldMeasurement {
public:
    uint64_t first_passes{}, levels{}, first_columns{};
    FoldMeasurement() : previous_(current_) { current_ = this; }
    ~FoldMeasurement() { current_ = previous_; }
    FoldMeasurement(const FoldMeasurement&) = delete;
    FoldMeasurement& operator=(const FoldMeasurement&) = delete;
private:
    friend class CommonFold;
    static void record(bool first, size_t columns) {
        for (auto* p = current_; p; p = p->previous_) {
            ++p->levels;
            if (first) {
                ++p->first_passes;
                p->first_columns += columns;
            }
        }
    }
    inline static thread_local FoldMeasurement* current_{};
    FoldMeasurement* previous_;
};

// The three membership matrices have identical P, H_c and role rows. Their
// two C rows differ from the common matrix by a column-independent -C'_i.
// Every public recursion map is linear over F_p. Consequently the same
// offset at every column remains column independent after each 8-to-1 step.
class CommonFold {
public:
    using Commitment = std::array<uint8_t, 4 * bloom::D>;
    static constexpr size_t inputs = 3;
    using Refresh = std::array<Commitment, inputs>;

    // base = ring(ledger, zero commitment, auth_keys); it must outlive this
    // object. An authenticated large population may supply its exact first
    // fold through RingSource. Ordinary consensus uses explicit columns.
    CommonFold(const bloom::Ring& base, const Refresh& refreshed)
        : base_(base), columns_(base.size()), width_(base.nd) {
        require(width_ == 16 * bloom::D && columns_ >= bloom::D &&
                columns_ <= (size_t(1) << 27), "invalid shared membership dimensions");
        size_t n = columns_;
        while (n > bloom::D && n % 8 == 0) n /= 8;
        require(n == bloom::D, "invalid shared membership depth");
        require(!base.periodic_count_for_bench && !base.distinct_bench_notes &&
                (base.source ? base.coeffs.empty() : base.coeffs.size() == columns_ * width_),
                "invalid shared membership matrix");
        for (size_t lane = 0; lane < inputs; ++lane) {
            offsets_[lane].resize(width_);
            for (size_t j = 0; j < 2 * bloom::D; ++j) {
                const auto& c = refreshed[lane];
                const unsigned x = unsigned(c[2*j]) | (unsigned(c[2*j+1]) << 8);
                require(x < bloom::P, "noncanonical refreshed membership commitment");
                offsets_[lane][2 * bloom::D + j] = x ? bloom::P - x : 0;
            }
        }
    }
    CommonFold(bloom::Ring&&, const Refresh&) = delete;
    CommonFold(const CommonFold&) = delete;
    CommonFold& operator=(const CommonFold&) = delete;

    size_t columns() const { return columns_; }

    void advance(std::span<const uint16_t> phi) {
        require(columns_ > bloom::D && phi.size() == 8 * width_,
                "invalid shared membership fold challenge");
        require(std::all_of(phi.begin(), phi.end(), [](uint16_t x) { return x < bloom::P; }),
                "noncanonical shared membership fold challenge");
        auto next = base_.source && table_.empty() ? base_.source->first_fold(phi) :
            bloom::fold_step_with_workers(phi, table_.empty() ? base_.coeffs : table_, width_,
                                          base_.source ? 4U : 1U);
        const size_t next_count = columns_ / 8;
        require(next.size() == next_count * bloom::D, "invalid shared membership fold result");

        for (auto& offset : offsets_) {
            std::array<uint16_t, bloom::D> reduced{};
            for (size_t row = 0; row < 8; ++row) {
                uint64_t sum = 0;
                for (size_t j = 0; j < width_; ++j)
                    sum += uint64_t(phi[row * width_ + j]) * offset[j];
                std::fill_n(reduced.begin() + row * 8, 8, uint16_t(sum % bloom::P));
            }
            offset.assign(reduced.begin(), reduced.end());
        }
        FoldMeasurement::record(table_.empty(), columns_);
        table_ = std::move(next);
        columns_ = next_count;
        width_ = bloom::D;
    }

    bloom::Poly column(size_t lane, size_t index) const {
        require(lane < inputs && !table_.empty() && index < columns_, "invalid shared fold column");
        bloom::Poly result{};
        for (size_t j = 0; j < bloom::D; ++j)
            result[j] = add(table_[index * bloom::D + j], offsets_[lane][j]);
        return result;
    }

    std::vector<uint16_t> final_table(size_t lane) const {
        require(lane < inputs && columns_ == bloom::D && !table_.empty(),
                "shared fold has not reached its final table");
        std::vector<uint16_t> result(table_.size());
        for (size_t j = 0; j < result.size(); ++j)
            result[j] = add(table_[j], offsets_[lane][j % bloom::D]);
        return result;
    }

    // For 64 role columns the membership verifier opens the original matrix
    // directly. Materialization here is bounded to the unrecursed base case.
    bloom::Ring direct_ring(size_t lane) const {
        require(lane < inputs && columns_ == bloom::D && table_.empty() && !base_.source,
                "invalid direct shared membership matrix");
        bloom::Ring result{width_, base_.coeffs};
        for (size_t j = 0; j < result.coeffs.size(); ++j)
            result.coeffs[j] = add(result.coeffs[j], offsets_[lane][j % width_]);
        return result;
    }

private:
    static void require(bool ok, const char* message) {
        if (!ok) throw std::invalid_argument(message);
    }
    static uint16_t add(uint16_t a, uint16_t b) {
        unsigned sum = unsigned(a) + b;
        return uint16_t(sum >= bloom::P ? sum - bloom::P : sum);
    }

    const bloom::Ring& base_;
    size_t columns_, width_;
    std::vector<uint16_t> table_;
    std::array<std::vector<uint16_t>, inputs> offsets_;
};
}
