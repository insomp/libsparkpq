#pragma once

#include "shielded_v6_types.hpp"
#include "shielded_owner_v6.hpp"

namespace sparkpq::shielded::v6::member {

namespace nb = native_bloom;
using v6::FundedCoin;
using owner::SpendKey; using owner::NullifierKey; using owner::Diversifier;
using owner::master_image; using owner::address_image; using owner::note_image; using owner::nullifier_key_image;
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
    SpendKey spending;
    NullifierKey nk;
    Diversifier delta;
    Opening original;
    Opening refreshed;
    MaskWitness masks;
    std::array<Seed,2> address_masks;
};

inline constexpr size_t rows = 16;
unsigned depth(size_t count);
size_t capacity(unsigned k);
Coeffs tag(const OfflineSuite&, const FundedCoin&, const NullifierKey&);
using PackedTag = std::array<uint8_t,48>;
PackedTag pack_tag(const Coeffs&);
Coeffs unpack_tag(const PackedTag&);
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
