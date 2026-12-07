#pragma once
#include "offline.hpp"
namespace sparkpq::native_bloom::offline_circuit {
// Fixed-length keyed SHAKE256: domain || 256-bit secret || 384-bit nonce.
// Circuit constraints are exact small integer equalities on binary variables.
Seed hash(const Seed& key,const OfflineNonce& nonce);
struct Circuit {
    std::vector<uint8_t> bits;
    std::vector<bloom::LinearConstraint> equations;
};
Circuit build(std::vector<uint8_t> prefix,size_t key,size_t nonce,size_t result);
bool satisfied(const Circuit&);
}
