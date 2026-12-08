#pragma once
#include "shielded_v6_types.hpp"
#include "shielded_values_v6.hpp"

namespace sparkpq::shielded::v6::wallet {
inline constexpr size_t kem_bytes=1088;
// diversifier, issuance flag, asset, amount, length-prefixed padded 31-byte memo
inline constexpr size_t shielded_plain_bytes=16+1+1+8+32;
inline constexpr size_t shielded_ciphertext_bytes=kem_bytes+1+shielded_plain_bytes+16;
inline constexpr size_t shielded_note_bytes=4+256+256+3*256+shielded_ciphertext_bytes;
Seed shielded_wallet_domain(const Seed& chain);
values::Blind bootstrap_blind(const Seed& chain,const FundedCoin&,uint8_t asset);
// Check both commitment rows against the public issuance terms. The host
// supplies the authenticated asset and amount and enforces its funding rules.
bool verify_bootstrap_note(const Seed& chain,const FundedCoin&,uint8_t asset,uint64_t amount) noexcept;
void validate_shielded_note(const FundedCoin&);
Bytes encode_shielded_note(const FundedCoin&);
FundedCoin decode_shielded_note(const Bytes&);
}
