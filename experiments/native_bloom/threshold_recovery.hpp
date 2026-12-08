#pragma once
#include "threshold_wallet.hpp"
#include <memory>

namespace sparkpq::native_bloom::wallet {

// A private off-chain backup record. It contains no cosigner spending key.
// slot = 1, 2 or 3; binding identifies the exact descriptor and suite.
// Holders should store these on separate devices with independent protection.
struct TrackingShare {
    uint8_t slot{};
    Seed binding{};
    Root value{};
    TrackingShare()=default;
    TrackingShare(const TrackingShare&)=delete;
    TrackingShare& operator=(const TrackingShare&)=delete;
    TrackingShare(TrackingShare&&) noexcept;
    TrackingShare& operator=(TrackingShare&&) noexcept;
    ~TrackingShare();
};

std::array<TrackingShare,3> backup_tracking(const OfflineSuite&,const ThresholdAddress&,const Root&);
std::unique_ptr<OfflineWallet> recover_tracking(const OfflineSuite&,const ThresholdAddress&,
                                               const TrackingShare&,const TrackingShare&);
// Explicit backup export for restoring protected device storage. On failure the
// function zeroes the output. The caller must erase it after persistence.
bool recover_tracking_root(const OfflineSuite&,const ThresholdAddress&,
                           const TrackingShare&,const TrackingShare&,Root& restored);

} // namespace sparkpq::native_bloom::wallet
