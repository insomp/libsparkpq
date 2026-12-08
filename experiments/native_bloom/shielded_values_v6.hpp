#pragma once

#include <bloom/lrs.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace sparkpq::shielded::v6::values {
using Bytes = std::vector<uint8_t>;
using Seed = std::array<uint8_t,32>;
inline constexpr size_t commitment_rows = 2;
inline constexpr size_t blind_polys = 16;
// Row-major, then coefficient order, with canonical little-endian field words.
using Commitment = std::array<uint8_t,commitment_rows * bloom::D * 2>;
// One packed, least-significant-bit first binary vector shared by P and both C rows.
using Blind = std::array<uint8_t,blind_polys * bloom::D / 8>;
struct Opening {
    uint8_t asset;     // 0 = FIRO, 1 = regtest USDC, 2 = regtest USDT
    uint64_t amount;   // smallest units of the selected asset
    Blind blind;
};
using Commitments = std::array<Commitment,7>;
using Openings = std::array<Opening,7>;
Commitment commit(const Opening&);
const bloom::Poly& amount_generator(size_t row,size_t asset);
const bloom::PolyVec& blind_generators(size_t row);

// The first three commitments are refreshed inputs, followed by four outputs.
Bytes prove_balance(const Seed& intent,uint64_t fee,const Commitments&,const Openings&,const Seed& coins);
bool verify_balance(const Seed& intent,uint64_t fee,const Commitments&,const Bytes& proof);
} // namespace sparkpq::shielded::v6::values
