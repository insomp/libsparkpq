#pragma once
#include "native.hpp"
namespace sparkpq::native_bloom {
// Separate, incompatible research suite. No security or consensus claim.
inline constexpr size_t OFFLINE_BASE=16, OFFLINE_MASK=40, OFFLINE_KEY=OFFLINE_BASE+OFFLINE_MASK;
inline constexpr size_t OFFLINE_NONCE_POLY=OFFLINE_KEY+1+2*R;
inline constexpr size_t OFFLINE_RESULT_POLY=OFFLINE_NONCE_POLY+6;
inline constexpr size_t OFFLINE_PREFIX_POLYS=OFFLINE_RESULT_POLY+4;
namespace threshold { struct MemberBuilder; }
using OfflineNonce=std::array<uint8_t,48>;
class OfflineSuite {
public:
    explicit OfflineSuite(Seed setup_seed);
    static Seed suite_id(const Seed& setup_seed);
    const Seed& seed()const{return values_.seed();}
    const Suite& values()const{return values_;}
    const bloom::PolyVec& master_matrix()const{return values_.base_.A;}
    const bloom::PolyVec& mask_matrix()const{return A_mask_;}
    const bloom::Poly& value_generator()const{return values_.G_;}
    const bloom::PolyVec& blind_generators()const{return values_.H_;}
    bloom::PolyVec mask_polynomials(const Seed& mask_seed)const;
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
    friend struct threshold::MemberBuilder;
    std::vector<uint8_t> member_prefix(const SpendWitness&,const Input&)const;
    Suite values_;
    bloom::PolyVec A_mask_;
    bloom::PublicParams parameters(std::vector<bloom::LinearConstraint>,size_t m, size_t rows=10, const Seed* proof_seed=nullptr)const;
    bloom::Ring ring(const std::vector<Coin>&,const bloom::Poly&)const;
};
}
