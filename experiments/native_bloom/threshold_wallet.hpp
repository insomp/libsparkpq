#pragma once
#include "threshold_member.hpp"
#include "wallet.hpp"

namespace sparkpq::native_bloom::wallet {

// This descriptor is exchanged off-chain. The funded record carries fresh
// masked keys. The tracking wallet never receives the three signing secrets.
struct ThresholdAddress {
    OfflineAddress tracking;
    threshold::Policy roster;
};

struct ThresholdPayment {
    threshold::FundedCoin funded;
    Opening opening;
};

struct ThresholdScanned {
    Opening opening;
    std::array<Seed,3> masks;
};

struct ThresholdOwned {
    Owned owner;
    std::array<Seed,3> masks;
};

Bytes encode_threshold_address(const ThresholdAddress&);
ThresholdAddress decode_threshold_address(const Bytes&);
ThresholdPayment pay_threshold(const OfflineSuite&,const Seed& chain,const ThresholdAddress&,Amount);
std::optional<ThresholdScanned> scan_threshold(const OfflineSuite&,const OfflineView&,
                                                const threshold::Policy&,const threshold::FundedCoin&);
std::optional<ThresholdOwned> recover_threshold(const OfflineSuite&,const OfflineWallet&,
                                                const threshold::Policy&,const threshold::FundedCoin&);

} // namespace sparkpq::native_bloom::wallet
