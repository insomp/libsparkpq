#pragma once

#include "threshold_member.hpp"

namespace sparkpq::shielded::v6 {
using native_bloom::Bytes;
using native_bloom::Coeffs;
using native_bloom::Seed;

// Two ring elements, in row-major coefficient order. Consensus codecs require
// canonical residues and write each coefficient as a little-endian uint16.
struct Coin {
    Coeffs key;
    std::array<uint32_t, 2 * bloom::D> commitment{};
    Bytes note;
};

struct FundedCoin {
    Coin coin;
    native_bloom::threshold::Policy roles;
};
}
