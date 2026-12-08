#pragma once

#include "threshold_member.hpp"
#include "shielded_values.hpp"

namespace sparkpq::shielded::member {

namespace nb = native_bloom;
using nb::threshold::FundedCoin;
using nb::threshold::AuthKeys;
using nb::threshold::MaskWitness;
using nb::Bytes;
using nb::Coeffs;
using nb::Seed;
using nb::OfflineSuite;
using values::Commitment;
using values::Opening;

struct Witness {
    size_t index;
    bloom::SecretKey tracking;
    Opening original;
    Opening refreshed;
    MaskWitness masks;
};

inline constexpr size_t rows = 9;
unsigned depth(size_t count);
size_t capacity(unsigned k);
Coeffs tag(const OfflineSuite&, const FundedCoin&, const bloom::SecretKey&);
Coeffs factors(const FundedCoin&);
bloom::PublicParams parameters(const OfflineSuite&, const Coeffs& nullifier, unsigned k);
Coeffs column(const FundedCoin&, const Coeffs& factors, const Commitment& refreshed,
              const AuthKeys&, unsigned pair);
std::pair<size_t,bloom::SecretKey> witness(const OfflineSuite&, const FundedCoin&, size_t count,
    const Coeffs& nullifier, const Commitment&, const AuthKeys&, const Witness&);
Seed header_fingerprint(const FundedCoin&);
Seed header_digest(const std::vector<FundedCoin>&);
Seed statement_digest(const Seed& header_digest, size_t count, const Commitment&, const AuthKeys&);
bloom::Ring ring(const std::vector<FundedCoin>&, const Commitment&, const AuthKeys&);
Bytes sign(const OfflineSuite&,const std::vector<FundedCoin>&,const Coeffs& nullifier,
           const Commitment&,const AuthKeys&,const Witness&,const Seed& intent,const Seed& randomness);
bool verify(const OfflineSuite&,const std::vector<FundedCoin>&,const Coeffs& nullifier,
            const Commitment&,const AuthKeys&,const Seed& intent,const Bytes& proof);

// A caller must construct the ring and header digest from the same authenticated
// ordered ledger. The public statement digest also binds the size and per-input data.
Bytes sign_ring(const OfflineSuite&,const bloom::Ring&,const Seed& headers,size_t count,
                const FundedCoin& selected,const Coeffs&,const Commitment&,const AuthKeys&,
                const Witness&,const Seed& intent,const Seed& randomness);
bool verify_ring(const OfflineSuite&,const bloom::Ring&,const Seed& headers,size_t count,
                 const Coeffs&,const Commitment&,const AuthKeys&,const Seed& intent,const Bytes& proof);
}
