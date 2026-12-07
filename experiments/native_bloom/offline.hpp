#pragma once
#include "native.hpp"
namespace sparkpq::native_bloom {
// Separate, incompatible research suite. No security or consensus claim.
inline constexpr size_t OFFLINE_BASE=16, OFFLINE_MASK=40, OFFLINE_KEY=OFFLINE_BASE+OFFLINE_MASK;
using OfflineNonce=std::array<uint8_t,48>;
class OfflineSuite {
public:
    explicit OfflineSuite(Seed setup_seed);
    static Seed suite_id(const Seed& setup_seed);
    const Seed& seed()const{return values_.seed();}
    const Suite& values()const{return values_;}
    bloom::KeyPair master(const Seed&)const;
    Coeffs diversify(const Coeffs& master_public,const Seed& mask_seed)const;
    bloom::SecretKey spend_key(const bloom::SecretKey& master_secret,const Seed& mask_seed)const;
    Coeffs public_key(const bloom::SecretKey&)const;
    OfflineNonce nonce(const Coeffs&)const;
    Coeffs tag(const bloom::SecretKey&)const;
    // Only 64-member rings in this large circuit feasibility experiment.
    Bytes sign_member(const std::vector<Coin>&,const SpendWitness&,const Input&,const Bytes&,const Seed&)const;
    bool verify_member(const std::vector<Coin>&,const Input&,const Bytes&)const;
private:
    friend struct OfflineProofTestAccess;
    Suite values_;
    bloom::PolyVec A_mask_;
    bloom::PublicParams parameters(std::vector<bloom::LinearConstraint>,size_t m)const;
    bloom::Ring ring(const std::vector<Coin>&,const bloom::Poly&)const;
};
}
