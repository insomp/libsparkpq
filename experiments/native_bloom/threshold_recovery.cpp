#include "threshold_recovery.hpp"
#include <bloom/shake.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdexcept>
#include <string_view>

namespace sparkpq::native_bloom::wallet {
namespace {
void erase(Root& secret) noexcept { OPENSSL_cleanse(secret.data(),secret.size()); }
struct TemporaryRoot {
    Root bytes{};
    ~TemporaryRoot(){erase(bytes);}
};

// GF(2^8) with modulus X^8+X^4+X^3+X+1. The loop has no secret-indexed
// lookups and a fixed iteration count, including when the slope byte is zero.
constexpr uint8_t mul(uint8_t x,uint8_t y){
    uint8_t result=0;
    for(unsigned bit=0;bit<8;++bit){
        result^=x & uint8_t(0u-(y&1u));
        x=uint8_t(x<<1) ^ (uint8_t(0u-(x>>7))&0x1b);
        y>>=1;
    }
    return result;
}
constexpr std::array<uint8_t,4> inverse={0,1,0x8d,0xf6};
static_assert(mul(2,inverse[2])==1 && mul(3,inverse[3])==1 && mul(0x57,0x13)==0xfe);

Seed binding(const OfflineSuite& suite,const ThresholdAddress& address){
    if(address.tracking.suite!=suite.seed()) throw std::invalid_argument("tracking backup suite");
    constexpr std::string_view domain="FiroPQ/threshold/tracking-backup/v1";
    Bytes frame(domain.begin(),domain.end());
    const auto canonical=encode_threshold_address(address);
    frame.insert(frame.end(),canonical.begin(),canonical.end());
    Seed digest{};
    bloom::Shake256(frame).squeeze(digest);
    return digest;
}
bool matches(const OfflineWallet& wallet,const ThresholdAddress& target){
    return encode_offline_address(wallet.address())==encode_offline_address(target.tracking);
}
std::unique_ptr<OfflineWallet> recover(const OfflineSuite& suite,const ThresholdAddress& address,
        const TrackingShare& a,const TrackingShare& b,Root& restored){
    erase(restored);
    if(a.slot<1 || a.slot>3 || b.slot<1 || b.slot>3 || a.slot==b.slot) return {};
    try {
        const auto expected=binding(suite,address);
        if(a.binding!=expected || b.binding!=expected) return {};
        const uint8_t denominator_inverse=inverse[a.slot^b.slot];
        const uint8_t weight_a=mul(b.slot,denominator_inverse);
        const uint8_t weight_b=mul(a.slot,denominator_inverse);
        TemporaryRoot intercept;
        for(size_t i=0;i<intercept.bytes.size();++i)
            intercept.bytes[i]=mul(weight_a,a.value[i]) ^ mul(weight_b,b.value[i]);
        auto wallet=std::make_unique<OfflineWallet>(intercept.bytes,address.tracking.chain,suite);
        if(!matches(*wallet,address)) return {};
        restored=intercept.bytes;
        return wallet;
    } catch(const std::exception&){return {};}
}
} // namespace

TrackingShare::TrackingShare(TrackingShare&& rhs) noexcept
    :slot(rhs.slot),binding(rhs.binding),value(rhs.value){
    erase(rhs.value);rhs.slot=0;
}
TrackingShare& TrackingShare::operator=(TrackingShare&& rhs) noexcept{
    if(this!=&rhs){
        erase(value);slot=rhs.slot;binding=rhs.binding;value=rhs.value;
        erase(rhs.value);rhs.slot=0;
    }
    return *this;
}
TrackingShare::~TrackingShare(){erase(value);}

std::array<TrackingShare,3> backup_tracking(const OfflineSuite& suite,const ThresholdAddress& address,
                                           const Root& tracking_seed){
    const auto expected=binding(suite,address);
    const OfflineWallet wallet(tracking_seed,address.tracking.chain,suite);
    if(!matches(wallet,address)) throw std::invalid_argument("seed does not control tracking address");
    TemporaryRoot slope;
    if(RAND_priv_bytes(slope.bytes.data(),int(slope.bytes.size()))!=1)
        throw std::runtime_error("tracking backup entropy unavailable");
    std::array<TrackingShare,3> shares;
    for(size_t i=0;i<shares.size();++i){
        auto& share=shares[i];
        share.slot=uint8_t(i+1);
        share.binding=expected;
        for(size_t j=0;j<share.value.size();++j)
            share.value[j]=tracking_seed[j]^mul(share.slot,slope.bytes[j]);
    }
    return shares;
}

std::unique_ptr<OfflineWallet> recover_tracking(const OfflineSuite& suite,const ThresholdAddress& address,
                                               const TrackingShare& a,const TrackingShare& b){
    TemporaryRoot secret;
    return recover(suite,address,a,b,secret.bytes);
}
bool recover_tracking_root(const OfflineSuite& suite,const ThresholdAddress& address,const TrackingShare& a,
                           const TrackingShare& b,Root& restored){
    return bool(recover(suite,address,a,b,restored));
}
} // namespace sparkpq::native_bloom::wallet
