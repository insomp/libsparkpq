#pragma once
#include "shielded_note.hpp"
#include "shielded_values.hpp"
#include "threshold_wallet.hpp"

namespace sparkpq::native_bloom::wallet {
struct ShieldedOwned {
    bloom::SecretKey tracking;
    std::array<Seed,3> masks;
    shielded::values::Opening opening;
    ShieldedOwned()=default;
    ShieldedOwned(const ShieldedOwned&)=delete;
    ShieldedOwned& operator=(const ShieldedOwned&)=delete;
    ShieldedOwned(ShieldedOwned&&) noexcept=default;
    ~ShieldedOwned();
};
shielded::values::Opening fresh_shielded_opening(uint8_t asset,Amount amount);
Bytes encode_shielded_opening(const shielded::values::Opening&);
shielded::values::Opening decode_shielded_opening(const Bytes&);
threshold::FundedCoin shielded_pay(const OfflineSuite&,const Seed& chain,const ThresholdAddress&,
                                    const shielded::values::Opening&);
std::optional<ShieldedOwned> shielded_recover(const OfflineSuite&,const OfflineWallet&,
        const threshold::Policy&,const threshold::FundedCoin&);
}
