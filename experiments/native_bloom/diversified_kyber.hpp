#pragma once

#include <array>
#include <cstdint>

namespace sparkpq::shielded::dk {
using Key = std::array<uint8_t,32>;
using D = std::array<uint8_t,16>;
using Public = std::array<uint8_t,1152>;
using Cipher = std::array<uint8_t,1088>;

// Research diversified K-PKE. The address determines the public matrix.
// Each receiving wallet keeps the same z across addresses and derives fresh
// deterministic noise per diversifier under the independent error root.
Public public_key(const Key& zseed,const Key& error_root,const D& address);
bool canonical(const Public& pk);
Cipher encrypt(const Public& pk,const D& address,const Key& message);
// Tentative plaintext only. The wallet must authenticate the envelope, rebuild
// the addressed key, and compare the entire re-encryption before delivery.
Key decrypt(const Key& zseed,const Cipher& ciphertext);
}
