#pragma once
#include "threshold_member.hpp"
#include "offline_circuit.hpp"

namespace sparkpq::native_bloom::threshold {
// Internal native proof construction. The public verifier must reject
// inconsistent witnesses even when a prover bypasses all wallet checks.
struct MemberBuilder {
    static bloom::PublicParams parameters(const OfflineSuite&,offline_circuit::Circuit&);
    static Bytes note_prefix(const OfflineSuite&,const SpendWitness&,const Input&);
    static bloom::Ring ring(const OfflineSuite&,const std::vector<FundedCoin>&,
                            const Input&,const AuthKeys&);
    static Bytes prove(const OfflineSuite&,const bloom::Ring&,size_t column,Bytes prefix,
                       const Input&,const AuthKeys&,const Bytes& message,const Seed& randomness);
};
}
