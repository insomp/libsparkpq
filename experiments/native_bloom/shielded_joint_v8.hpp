#pragma once
#include "shielded_joint_v7.hpp"

namespace sparkpq::shielded::v8::joint {
using v7::joint::Bytes;
using v7::joint::Commitments;
using v7::joint::Exchange;
using v7::joint::LocalProof;
using v7::joint::Seed;
using v7::joint::Terminal;
inline constexpr std::string_view terminal_domain = "SparkPQ/shielded/v8/one-input/terminal";

inline Seed challenge(const Seed& intent,const Commitments& all) {
    return v7::joint::challenge(intent,all,terminal_domain);
}

template<class Prove>
auto prove_part(size_t slot,const Seed& intent,const Exchange& exchange,Prove prove) {
    return v7::joint::prove_part(slot,intent,exchange,prove,terminal_domain);
}

// The one-input prover uses the same scoped backend hook as the balance
// prover. Pause the consumed membership hook during the balance exchange,
// then restore it so a rejected membership response restarts all four parts.
class MembershipPause {
    bloom::joint::detail::State* saved_;
public:
    MembershipPause(): saved_(bloom::joint::detail::active) {
        if(saved_ && (!bloom::joint::detail::signing() || !saved_->used))
            throw std::logic_error("membership terminal has not been reached");
        bloom::joint::detail::active=nullptr;
    }
    MembershipPause(const MembershipPause&)=delete;
    MembershipPause& operator=(const MembershipPause&)=delete;
    ~MembershipPause(){bloom::joint::detail::active=saved_;}
};

template<class ProveMember,class ProveBalance,class Publish>
LocalProof prove_local(const Seed& intent,const std::array<Seed,2>& devices,
                       ProveMember prove_member,ProveBalance prove_balance,Publish publish) {
    auto membership=[&](const Terminal& terminal) {
        return prove_member([&](const Seed& local) {
            MembershipPause pause;
            return terminal(local);
        });
    };
    return v7::joint::prove_local(intent,devices,membership,prove_balance,publish,terminal_domain);
}

template<class CheckMember,class CheckOther>
bool verify(const Seed& intent,const Seed& common,CheckMember check_member,CheckOther check_other) {
    return v7::joint::verify(intent,common,check_member,check_other,terminal_domain);
}
}
