#pragma once
#include "threshold_member.hpp"

namespace sparkpq::native_bloom::wallet {
// SPN1 is used only in the shielded three-asset suite. The unencrypted
// header consists of the one-time owner key, typed commitment and role keys.
inline constexpr size_t shielded_plain_bytes=1+8+192;
inline constexpr size_t shielded_ciphertext_bytes=1088+12+shielded_plain_bytes+16;
inline constexpr size_t shielded_note_bytes=4+256+128+3*256+shielded_ciphertext_bytes;
Seed shielded_wallet_domain(const Seed& chain);
Bytes encode_shielded_note(const threshold::FundedCoin&);
threshold::FundedCoin decode_shielded_note(const Bytes&);
}
