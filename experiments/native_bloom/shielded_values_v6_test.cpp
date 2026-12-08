#include "shielded_values_v6.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <bit>
#include <iostream>
#include <limits>
#include <stdexcept>

// Exercise the actual verifier with fresh BLOOM proofs for invalid witnesses.
// These implementation-level hooks are deliberately absent from the wallet API.
namespace sparkpq::shielded::v6::values::detail {
bloom::PublicParams parameters(uint64_t fee);
bloom::Ring ring_for(const Commitments&);
Bytes message(const Seed&,uint64_t,const Commitments&);
bloom::SecretKey witness(uint64_t,const Openings&);
}

namespace val = sparkpq::shielded::v6::values;
using namespace val;

void check(bool condition,const char* failure) {
    if (!condition) throw std::runtime_error(failure);
}
Commitments commitments(const Openings& openings) {
    Commitments cm;
    for (size_t i=0;i<cm.size();++i) cm[i]=commit(openings[i]);
    return cm;
}
int main() try {
    Seed seed{};
    bloom::Shake256 rng(seed);
    auto fresh=[&](){Seed s{};rng.squeeze(s);return s;};
    Seed intent=fresh();
    constexpr uint64_t fee=1000000;
    Openings o{{
        {0,100000000,{}},{1,100000000,{}},{2,80000000,{}},
        {0,99000000,{}},{1,60000000,{}},{1,40000000,{}},{2,80000000,{}}
    }};
    for (auto& note:o) rng.squeeze(note.blind);
    const auto cm=commitments(o);
    auto proof=prove_balance(intent,fee,cm,o,fresh());
    check(verify_balance(intent,fee,cm,proof),"valid balance");
    auto wide=o;
    constexpr uint64_t max=std::numeric_limits<uint64_t>::max();
    wide[0].amount=1'234'567; wide[3].amount=wide[0].amount-fee;
    wide[1].amount=max; wide[4].amount=1; wide[5].amount=max-1;
    wide[2].amount=(uint64_t{1}<<63)+13; wide[6].amount=wide[2].amount;
    const auto wide_cm=commitments(wide);
    auto wide_proof=prove_balance(intent,fee,wide_cm,wide,fresh());
    check(verify_balance(intent,fee,wide_cm,wide_proof),"independent 64-bit asset balances");
    --wide[6].amount;
    check(!verify_balance(intent,fee,commitments(wide),wide_proof),"one-atom change in high-bit balance");
    check(!verify_balance(intent,fee+1,cm,proof),"wrong fee");
    check(!verify_balance(fresh(),fee,cm,proof),"other transaction");
    auto altered=cm;
    altered[0][0]=altered[0][1]=255;
    check(!verify_balance(intent,fee,altered,proof),"noncanonical commitment");

    constexpr size_t row_bytes=2*bloom::D;
    static_assert(row_bytes==128 && sizeof(Commitment)==256 && sizeof(Blind)==128);
    altered=cm;
    altered[0][row_bytes]=altered[0][row_bytes+1]=255;
    check(!verify_balance(intent,fee,altered,proof),"noncanonical second commitment row");

    // Delta in the constant term of r[0] must affect BOTH rows as H[row][0].
    Opening base{1,0,{}};
    auto bit=base;bit.blind[0]=1;
    const auto base_cm=commit(base), bit_cm=commit(bit);
    check(blind_generators(0)!=blind_generators(1),"identical blinding matrices");
    for (size_t row=0;row<commitment_rows;++row) {
        const auto& first=blind_generators(row).front();
        for (size_t i=0;i<bloom::D;++i) {
            const auto off=row*row_bytes+2*i;
            const auto old=base_cm[off]+256u*base_cm[off+1];
            const auto changed=bit_cm[off]+256u*bit_cm[off+1];
            check((changed+bloom::P-old)%bloom::P==first[i],"incorrect shared r in commitment row");
        }
    }

    // Reopen one output of each asset using its private receipt, and rerandomize
    // all three inputs before proving the second transfer.
    Openings next{{o[3],o[4],o[6],o[3],o[4],o[5],o[6]}};
    next[3].amount-=fee; next[4].amount=50000000; next[5].amount=10000000;
    for(auto& note:next) rng.squeeze(note.blind);
    const auto next_cm=commitments(next);
    const auto second_intent=fresh();
    auto second=prove_balance(second_intent,fee,next_cm,next,fresh());
    check(verify_balance(second_intent,fee,next_cm,second),"change could not be spent");
    check(next_cm[0]!=cm[3] && next_cm[1]!=cm[4] && next_cm[2]!=cm[6],"reused public inputs");

    // Build invalid proofs against the verifier's exact parameters and message.
    // Both swaps deliberately keep the sum of the three raw asset totals equal.
    const auto pp=detail::parameters(fee);
    for (unsigned control=0;control<3;++control) {
        auto bad=o;
        if(control==0) { ++bad[4].amount; --bad[6].amount; }
        if(control==1) { bad[3].amount+=fee; bad[4].amount-=fee; }
        if(control==2) { bad[3].amount+=fee; bad[6].amount-=fee; }
        const auto bad_cm=commitments(bad);
        auto sk=detail::witness(fee,o);
        constexpr size_t degree=64,stride=4+blind_polys;
        constexpr size_t slack_start=7*stride*degree+3*7*3;
        for (size_t i=3;i<bad.size();++i) {
            const auto& n=bad[i];
            for (size_t b=0;b<degree;++b) sk.s[(i*stride+n.asset)*degree+b]=(n.amount>>b)&1u;
            const size_t slack_offset=slack_start+(i*3+n.asset)*7;
            const unsigned w=degree-std::popcount(n.amount);
            for (size_t b=0;b<7;++b) sk.s[slack_offset+b]=(w>>b)&1u;
        }
        auto ring=detail::ring_for(bad_cm);
        const auto sig=bloom::sign(pp,ring,bloom::ring_digest(ring),0,sk,
                                   detail::message(intent,fee,bad_cm),fresh());
        check(!verify_balance(intent,fee,bad_cm,sig.proof),"accepted invalid asset/fee balance");
    }
    // Rebind the transcript to a hybrid pair of rows. The value proof itself
    // must reject when no common r was supplied for both halves.
    for (size_t row=0;row<commitment_rows;++row) {
        auto mixed=cm;
        auto other=o[0];
        other.blind[0]^=1;
        const auto changed=commit(other);
        std::copy_n(changed.begin()+row*row_bytes,row_bytes,mixed[0].begin()+row*row_bytes);
        const auto r=detail::ring_for(mixed);
        const auto s=detail::witness(fee,o);
        const auto sig=bloom::sign(pp,r,bloom::ring_digest(r),0,s,
                                   detail::message(intent,fee,mixed),fresh());
        check(!verify_balance(intent,fee,mixed,sig.proof),"accepted rows opened by different blinds");
    }
    std::cout<<"PASS v6 two-row commitments with shared r, three-asset shielded balances, reopening all three assets, two token-fee "
                "rejections, stablecoin substitution, context and canonical encodings. "
             <<"Proof bytes "<<proof.size()<<" and "<<second.size()<<"\n";
    return 0;
} catch (const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
