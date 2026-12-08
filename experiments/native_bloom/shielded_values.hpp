#pragma once

#include <bloom/lrs.h>
#include <array>
#include <cstdint>
#include <vector>

namespace sparkpq::shielded::values {
using Bytes = std::vector<uint8_t>;
using Seed = std::array<uint8_t,32>;
using Commitment = std::array<uint8_t,128>;
using Blind = std::array<uint8_t,192>;
struct Opening {
    uint8_t asset;       // 0 native FIRO, 1 regtest USDC, 2 regtest USDT
    uint64_t amount;    // base units for the selected asset
    Blind blind;        // 24 degree-64 binary polynomials, LSB first
};
using Commitments = std::array<Commitment,7>;
using Openings = std::array<Opening,7>;
Commitment commit(const Opening&);
const bloom::PolyVec& blind_generators();

// The first three commitments open refreshed inputs. The last four open new
// outputs. The caller binds the chain, memberships, nullifiers and signer
// authorization in intent. Both functions support the scoped joint transcript.
Bytes prove_balance(const Seed& intent,uint64_t fee,const Commitments&,const Openings&,const Seed& coins);
bool verify_balance(const Seed& intent,uint64_t fee,const Commitments&,const Bytes& proof);
} // namespace sparkpq::shielded::values
