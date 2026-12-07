#pragma once

// Include after the packed benchmark fixture. This public deterministic
// population is for cost measurements. Only the 64 supplied notes are funded.
#include <algorithm>
#include <array>
#include <cstdint>
#include <thread>
#include <vector>

namespace packed_scale_cover {
constexpr size_t funded_count = 64;
constexpr size_t stride_words = 4 * bloom::D;
constexpr unsigned rank = 8;
// Public, reproducible benchmark seed; independent of every wallet/coin key.
constexpr uint64_t population_seed = 0xb59754ec8104f6adULL;

// A public permutation of two base-P digits, solely to distribute distinct
// synthetic prefixes without a single recognizable first-row marker.
inline std::pair<uint16_t,uint16_t> prefix(uint64_t ordinal) {
    uint32_t left = ordinal / bloom::P, right = ordinal % bloom::P;
    for (unsigned round=0; round<4; ++round) {
        auto state = population_seed ^ (uint64_t(round) << 32) ^ right;
        const auto next = uint32_t((left + mix(state) % bloom::P) % bloom::P);
        left=right;
        right=next;
    }
    return {uint16_t(left),uint16_t(right)};
}
inline std::array<size_t,funded_count> prepare(bloom::Ring& ring,unsigned k,unsigned threads=1) {
    check(k<=6 && threads>=1 && threads<=64,"invalid synthetic cover parameters");
    check(ring.nd==stride_words && ring.size()==funded_count &&
          ring.mapped_lab.empty() && !ring.expand_lab,"expected 64 owned native rows");
    const size_t gap=size_t(1) << (3*k), total=funded_count*gap;
    std::array<size_t,funded_count> slots;
    for (size_t i=0;i<funded_count;++i) slots[i]=i*gap;
    if (k==0) return slots;

    auto funded=std::move(ring.coeffs);
    std::array<uint32_t,funded_count> protected_prefix{};
    for (size_t i=0;i<funded_count;++i) {
        const auto* coin=funded.data()+i*stride_words;
        protected_prefix[i]=uint32_t(coin[0])*bloom::P+coin[1];
    }
    std::sort(protected_prefix.begin(),protected_prefix.end());
    // Original synthetic ordinals are smaller than total. Each collision
    // with a funded prefix uses its own disjoint progression slot + m*total.
    // At most 64 distinct prefixes can be blocked; even at 2^24 the next
    // candidate remains within P^2, the permutation domain.
    check(uint64_t(total)*(funded_count+1) < uint64_t(bloom::P)*bloom::P,"prefix space exhausted");
    ring.coeffs.resize(total*stride_words);
    auto fill=[&](size_t begin,size_t end) {
        for (size_t slot=begin;slot<end;++slot) {
            auto* coin=ring.coeffs.data()+slot*stride_words;
            if (slot%gap==0) {
                std::copy_n(funded.data()+(slot/gap)*stride_words,stride_words,coin);
                continue;
            }
            uint64_t ordinal=slot;
            auto p=prefix(ordinal);
            while (std::binary_search(protected_prefix.begin(),protected_prefix.end(),
                                      uint32_t(p.first)*bloom::P+p.second)) {
                ordinal+=total;
                p=prefix(ordinal);
            }
            coin[0]=p.first;
            coin[1]=p.second;
            auto state=population_seed ^ ordinal;
            for (size_t j=2;j<3*bloom::D;++j) coin[j]=uint16_t(mix(state)%bloom::P);
            augment(coin,rank); // same admission and packing routine as real coins
        }
    };
    std::vector<std::thread> workers;
    for (unsigned t=1;t<threads;++t)
        workers.emplace_back(fill,total*t/threads,total*(t+1)/threads);
    fill(0,total/threads);
    for (auto& worker:workers) worker.join();
    return slots;
}
} // namespace packed_scale_cover
