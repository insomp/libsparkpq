#pragma once
#include "shielded_values_v6.hpp"

namespace sparkpq::shielded::v8::values {
using v6::values::Bytes;
using v6::values::Seed;
using v6::values::Commitment;
using v6::values::Opening;
using v6::values::commit;
// The refreshed input and the two outputs each open to the public fee asset.
using Commitments = std::array<Commitment,3>;
using Openings = std::array<Opening,3>;

Bytes prove_balance(const Seed& intent,uint8_t asset,uint64_t fee,const Commitments&,
                    const Openings&,const Seed& randomness);
bool verify_balance(const Seed& intent,uint8_t asset,uint64_t fee,const Commitments&,const Bytes&);
}
