#pragma once
#include "shielded_wallet_v6.hpp"
#include <span>

namespace sparkpq::shielded::v6::wallet::registry {
inline constexpr size_t maximum_bytes = 9 + address_limit/8 + 32;
Bytes encode(const Incoming&);
std::vector<uint32_t> decode(const Incoming&,std::span<const uint8_t>);
void read(const OfflineSuite&,Incoming&,const std::filesystem::path&);
}
