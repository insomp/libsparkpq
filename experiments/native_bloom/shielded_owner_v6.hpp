#pragma once
#include "offline.hpp"
#include "shielded_values_v6.hpp"

namespace sparkpq::shielded::v6::owner {
using native_bloom::Coeffs;
using native_bloom::OfflineSuite;
using SpendKey = std::array<uint8_t,96>;
using NullifierKey = std::array<uint8_t,64>;
using Diversifier = std::array<uint8_t,96>;

// Binary polynomials are packed coefficient-first, least significant bit first.
// Each row-major public matrix uses an independent SHAKE256 domain.
struct Matrices { bloom::PolyVec spend, nullifier, diversifier, blind; };
const Matrices& matrices(const OfflineSuite&);
Coeffs nullifier_key_image(const OfflineSuite&,const NullifierKey&);
Coeffs master_image(const OfflineSuite&,const SpendKey&,const NullifierKey&);
Coeffs address_image(const OfflineSuite&,const Coeffs& master,const Diversifier&);
Coeffs note_image(const OfflineSuite&,const Coeffs& address,const values::Blind&);
}
