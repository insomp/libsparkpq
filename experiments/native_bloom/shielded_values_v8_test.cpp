#include "shielded_values_v8.hpp"
#include "shielded_joint_v8.hpp"
#include <bloom/shake.h>
#include <iostream>
#include <limits>
#include <stdexcept>

// Exercise consensus verification with valid commitments to invalid openings,
// even when the public wallet would have declined to generate that witness.
namespace sparkpq::shielded::v8::values::detail {
bloom::PublicParams parameters(uint8_t,uint64_t);
bloom::Ring ring_for(uint8_t,const Commitments&);
bloom::SecretKey witness(uint8_t,uint64_t,const Openings&);
Bytes message(const Seed&,uint8_t,uint64_t,const Commitments&);
}

namespace v8=sparkpq::shielded::v8;
namespace val=v8::values;
namespace joint=v8::joint;
using namespace val;
void check(bool ok,const char* message) { if(!ok) throw std::runtime_error(message); }
template<class Test> void refuses(Test test) {
    try {test();} catch(const std::invalid_argument&) {return;}
    throw std::runtime_error("prover accepted invalid input");
}
Commitments commitments(const Openings& openings) {
    return {commit(openings[0]),commit(openings[1]),commit(openings[2])};
}

int main() try {
    Seed seed{8};
    bloom::Shake256 prng(seed);
    const auto random=[&] {Seed s;prng.squeeze(s);return s;};
    const auto intent=random();
    Openings o{};
    for(auto& note:o) prng.squeeze(note.blind);
    for(uint8_t asset=0;asset<3;++asset) {
        for(auto& note:o) note.asset=asset;
        // 255 + 255 + 255 creates a carry of two in the least-significant byte.
        o[1].amount=0x8fff; o[2].amount=0x1fff; o[0].amount=o[1].amount+o[2].amount+255;
        const auto cm=commitments(o);
        auto proof=prove_balance(intent,asset,255,cm,o,random());
        check(verify_balance(intent,asset,255,cm,proof),"valid asset payment failed");
        check(!verify_balance(intent,(asset+1)%3,255,cm,proof),"different fee asset accepted");
        check(!verify_balance(intent,asset,256,cm,proof),"different fee accepted");
        check(!verify_balance(random(),asset,255,cm,proof),"wrong intent accepted");
        auto swapped=o;
        swapped[1].asset=(asset+1)%3;
        refuses([&]{prove_balance(intent,asset,255,commitments(swapped),swapped,random());});
        const auto wrong=commitments(swapped);
        auto ring=detail::ring_for(asset,wrong);
        auto bad=bloom::sign(detail::parameters(asset,255),ring,bloom::ring_digest(ring),0,
                             detail::witness(asset,255,o),detail::message(intent,asset,255,wrong),random());
        check(!verify_balance(intent,asset,255,wrong,bad.proof),"output in another asset accepted");
    }
    constexpr auto max=std::numeric_limits<uint64_t>::max();
    for(auto& note:o)note.asset=2;
    o[0].amount=max; o[1].amount=max-256; o[2].amount=1;
    auto cm=commitments(o);
    auto proof=prove_balance(intent,2,255,cm,o,random());
    check(verify_balance(intent,2,255,cm,proof),"valid maximum input rejected");
    o[1].amount=o[2].amount=0;
    cm=commitments(o);
    proof=prove_balance(intent,2,max,cm,o,random());
    check(verify_balance(intent,2,max,cm,proof),"valid maximum fee rejected");
    auto nc=cm;
    nc[2][128]=nc[2][129]=255;
    check(!verify_balance(intent,2,max,nc,proof),"noncanonical second row accepted");
    check(!verify_balance(intent,3,max,cm,proof),"unsupported fee asset accepted");
    refuses([&]{prove_balance(intent,3,max,cm,o,random());});
    // Zero input cannot fund 2^64 total outgoing atoms, even though uint64_t addition wraps to zero.
    o[0].amount=0; o[1].amount=max; o[2].amount=0;
    auto wrap_cm=commitments(o);
    refuses([&]{prove_balance(intent,2,1,wrap_cm,o,random());});
    auto zero=o;
    zero[1].amount=0;
    auto forged=detail::witness(2,0,zero);
    constexpr size_t stride=(1+sparkpq::shielded::v6::values::blind_polys)*bloom::D;
    for(size_t b=0;b<64;++b) forged.s[stride+b]=1;
    for(size_t j=0;j<7;++j) forged.s[3*stride+2*j]=1;
    auto ring=detail::ring_for(2,wrap_cm);
    auto malformed=bloom::sign(detail::parameters(2,1),ring,bloom::ring_digest(ring),0,
                                forged,detail::message(intent,2,1,wrap_cm),random());
    check(!verify_balance(intent,2,1,wrap_cm,malformed.proof),"2^64 wrap accepted by verifier");

    joint::Commitments local{random(),{},{},{}};
    local[2]=random(); local[3]=random();
    auto balance_cm=commitments(zero);
    joint::LocalProof joint_proof;
    for(unsigned attempt=0;;++attempt) {
        check(attempt<512,"joint test exhausted budget");
        try {
            joint_proof=joint::prove_local(intent,{local[2],local[3]},[&](const joint::Terminal& terminal) {
                // A real single-input membership prover holds this exact scoped hook.
                return bloom::joint::detail::prove_with_challenge(terminal,[&] {
                    auto c=bloom::joint::detail::prover_challenge(local[0]);
                    return Bytes(c.begin(),c.end());
                },true);
            },[&]{return prove_balance(intent,2,0,balance_cm,zero,random());},
              [&](const joint::Commitments& all){local=all;});
            break;
        } catch(const bloom::joint::Retry&) {}
    }
    check(joint_proof.common==joint::challenge(intent,local),"fee-asset joint terminal mismatch");
    check(joint_proof.common!=sparkpq::shielded::v7::joint::challenge(intent,local),
          "v7 and v8 terminal domains collide");
    check(joint::verify(intent,joint_proof.common,[&](Seed& digest){digest=local[0];return true;},
        [&](size_t i) {
            if(i==1)return verify_balance(intent,2,0,balance_cm,joint_proof.balance);
            return bloom::joint::detail::capture(local[i],joint_proof.common);
        }),"valid terminal-bound balance rejected");
    check(!verify_balance(intent,2,0,balance_cm,joint_proof.balance),"joint value response accepted alone");
    std::cout<<"PASS same-asset fee on every asset, shared two-row commitments, uint64 boundaries, "
                "two-bit carries, terminal overflow and joint challenge\n";
} catch(const std::exception& e) {std::cerr<<e.what()<<"\n";return 1;}
