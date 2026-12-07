#include "native.hpp"
#include <bloom/shake.h>
#include <iostream>
#include <algorithm>
#include <stdexcept>
#include <chrono>

using namespace sparkpq::native_bloom;
namespace {
unsigned checks=0;
void check(bool x){++checks;if(!x)throw std::runtime_error("check "+std::to_string(checks));}
template<class F>void rejects(F&& f){bool fail=false;try{f();}catch(const std::exception&){fail=true;}check(fail);}
Seed seed(unsigned i){Seed s{};s[0]=uint8_t(i);s[1]=uint8_t(i>>8);s[2]=0x81;return s;}
}
int main(){try{
    const auto start=std::chrono::steady_clock::now();
    // Upstream Set I LRS, unmodified parameter/transcript path.
    auto pp=bloom::setup(bloom::make_params(1,0,true),seed(1));
    auto key=bloom::keygen(pp,seed(2));
    bloom::Ring original{128,std::vector<uint16_t>(64*128)};
    bloom::Shake128 random(seed(3));for(auto& c:original.coeffs)c=uint16_t(random.uniform_mod(bloom::P));
    std::copy(key.pk.begin(),key.pk.end(),original.coeffs.begin()+7*128);
    Bytes message{1,2};auto digest=bloom::ring_digest(original);
    auto sig=bloom::sign(pp,original,digest,7,key.sk,message,seed(4));
    check(bloom::verify(pp,original,digest,message,sig));
    check(!bloom::verify(pp,original,digest,Bytes{3},sig));
    auto sig2=bloom::sign(pp,original,digest,7,key.sk,Bytes{4},seed(5));check(bloom::link(sig,sig2));
    auto custom=pp;custom.experimental=true;
    custom.extra.push_back({{{0,1}},uint16_t(key.sk.s[0])});
    auto true_eq=bloom::sign(custom,original,digest,7,key.sk,message,seed(6));
    check(bloom::verify(custom,original,digest,message,true_eq));
    custom.extra[0].rhs=uint16_t(1-key.sk.s[0]);
    // Bypass wallet relation checks: raw prover on a false added equation.
    auto false_eq=bloom::sign(custom,original,digest,7,key.sk,message,seed(7));
    check(!bloom::verify(custom,original,digest,message,false_eq));
    std::cout<<"PASS original BLOOM LRS, signature "<<sig.size()<<" bytes"<<std::endl;

    Suite s(seed(10));std::vector<Owned> owners;std::map<Seed,Amount> funding;
    for(unsigned i=0;i<64;++i)owners.push_back(s.coin(i==0?1234567890ULL:i==1?765432110ULL:1000+i,seed(100+i),seed(200+i),Bytes{9,uint8_t(i)}));
    for(unsigned i=0;i<32;++i)funding.emplace(seed(300+i),owners[2*i].opening.amount+owners[2*i+1].opening.amount+1);
    LabPool pool(s,seed(20),seed(21),funding);
    Block mint{seed(22),pool.tip(),1,{}};
    for(unsigned i=0;i<32;++i){
        MintPQ m{seed(300+i),1,{owners[2*i].coin,owners[2*i+1].coin},{}};
        const auto msg=pool.message(m);
        m.value_proof=s.prove_values({},m.coins,funding.at(m.funding),1,{owners[2*i].opening,owners[2*i+1].opening},msg,seed(400+i));
        if(i==0){
            check(s.verify_values({},m.coins,funding.at(m.funding),1,msg,m.value_proof));
            check(!s.verify_values({},m.coins,funding.at(m.funding)+1,1,msg,m.value_proof));
            auto bad=m;bad.coins[0].note.push_back(1);
            check(!s.verify_values({},bad.coins,funding.at(m.funding),1,pool.message(bad),m.value_proof));
            rejects([&]{s.prove_values({},m.coins,funding.at(m.funding)+1,1,{owners[0].opening,owners[1].opening},msg,seed(900));});
            std::cout<<"PASS genuine mint value proof "<<m.value_proof.size()<<" bytes"<<std::endl;
        }
        mint.ops.push_back(std::move(m));
    }
    check(pool.connect(mint)==Result::Ok);check(pool.ring().size()==64);check(!pool.funding_available(seed(300)));
    const auto liability=pool.outstanding();
    auto recipient=s.coin(1312345678ULL,seed(600),seed(601),Bytes{1,9});
    auto change=s.coin(687644322ULL,seed(602),seed(603),Bytes{1,8});
    SpendPQ spend;spend.anchor=pool.tip();spend.fee=10000;spend.coins={recipient.coin,change.coin};
    auto r0=s.blind(owners[0].opening.amount,seed(610)),r1=s.blind(owners[1].opening.amount,seed(611));
    spend.inputs={{s.tag(owners[0].secret),s.commit(r0),{}},{s.tag(owners[1].secret),s.commit(r1),{}}};
    auto msg=pool.message(spend);
    spend.inputs[0].proof=s.sign_member(pool.ring(),{0,owners[0],r0},spend.inputs[0],msg,seed(620));
    spend.inputs[1].proof=s.sign_member(pool.ring(),{1,owners[1],r1},spend.inputs[1],msg,seed(621));
    std::vector<bloom::Poly> in{spend.inputs[0].refreshed,spend.inputs[1].refreshed};
    std::vector<Opening> opens{r0,r1,recipient.opening,change.opening};
    spend.value_proof=s.prove_values(in,spend.coins,0,spend.fee,opens,msg,seed(622));
    check(s.verify_member(pool.ring(),spend.inputs[0],msg));
    check(s.verify_values(in,spend.coins,0,spend.fee,msg,spend.value_proof));
    // The wallet's low-value/high-value substitution is rejected even before proving.
    auto wrong=s.blind(owners[1].opening.amount,seed(630));auto bad=spend.inputs[0];bad.refreshed=s.commit(wrong);
    rejects([&]{s.sign_member(pool.ring(),{0,owners[0],wrong},bad,msg,seed(631));});
    check(!s.verify_member(pool.ring(),bad,msg));
    auto different=pool.ring();different[0].commitment=different[1].commitment;
    check(!s.verify_member(different,spend.inputs[0],msg));
    std::swap(different[0],different[1]);check(!s.verify_member(different,spend.inputs[0],msg));
    auto corrupt=spend.inputs[0];corrupt.proof[corrupt.proof.size()/2]^=1;
    check(!s.verify_member(pool.ring(),corrupt,msg));
    auto malformed=spend.value_proof;malformed.pop_back();
    check(!s.verify_values(in,spend.coins,0,spend.fee,msg,malformed));
    check(!s.verify_values(in,spend.coins,0,spend.fee+1,msg,spend.value_proof));
    auto wrongtx=spend;wrongtx.fee++;check(pool.connect({seed(23),pool.tip(),2,{wrongtx}})==Result::InvalidProof);
    check(pool.height()==1&&pool.outstanding()==liability&&!pool.spent(spend.inputs[0].tag));
    check(pool.connect({seed(23),pool.tip(),2,{spend,spend}})==Result::DuplicateTag);
    check(pool.height()==1&&!pool.spent(spend.inputs[0].tag));
    check(pool.connect({seed(23),pool.tip(),2,{spend}})==Result::Ok);
    check(pool.outstanding()==liability-spend.fee&&pool.ring().size()==66&&pool.spent(spend.inputs[0].tag));
    SpendPQ next;next.anchor=pool.tip();next.cover_start=2;next.fee=1;next.exits={{recipient.opening.amount-1,Bytes{0x51}}};
    auto fresh=s.blind(recipient.opening.amount,seed(660));next.inputs={{s.tag(recipient.secret),s.commit(fresh),{}}};
    const auto nm=pool.message(next);next.inputs[0].proof=s.sign_member(pool.cover(next),{62,recipient,fresh},next.inputs[0],nm,seed(661));
    next.value_proof=s.prove_values({next.inputs[0].refreshed},{},0,recipient.opening.amount,{fresh},nm,seed(662));
    check(pool.connect({seed(25),pool.tip(),3,{next}})==Result::Ok);
    check(pool.outstanding()==liability-spend.fee-recipient.opening.amount);
    check(pool.disconnect(seed(25))==Result::Ok);
    check(pool.disconnect(seed(23))==Result::Ok);check(pool.ring().size()==64&&!pool.spent(spend.inputs[0].tag));
    // Transparent redemption using the SAME coin, now permitted after rollback.
    SpendPQ redeem;redeem.anchor=pool.tip();redeem.fee=100;redeem.exits={{owners[0].opening.amount-100,Bytes{0x51}}};
    auto r=s.blind(owners[0].opening.amount,seed(640));
    redeem.inputs={{s.tag(owners[0].secret),s.commit(r),{}}};
    auto rm=pool.message(redeem);redeem.inputs[0].proof=s.sign_member(pool.ring(),{0,owners[0],r},redeem.inputs[0],rm,seed(641));
    redeem.value_proof=s.prove_values({redeem.inputs[0].refreshed},{},0,owners[0].opening.amount,{r},rm,seed(642));
    check(redeem.inputs[0].tag==spend.inputs[0].tag);
    check(pool.connect({seed(24),pool.tip(),2,{redeem}})==Result::Ok);
    check(pool.outstanding()==liability-owners[0].opening.amount);
    // Direct 512-key cryptographic regression of the actual recursion kernel.
    auto large=pool.ring();
    for(unsigned i=64;i<512;++i)large.push_back(s.coin(1+i,seed(2000+i),seed(3000+i),Bytes{7}).coin);
    auto bigowner=s.coin(1234567890ULL,seed(100),seed(200),Bytes{9,0});
    auto bigfresh=s.blind(bigowner.opening.amount,seed(700));
    Input big{s.tag(bigowner.secret),s.commit(bigfresh),{}};
    Bytes bigmsg{1,7,9};big.proof=s.sign_member(large,{0,bigowner,bigfresh},big,bigmsg,seed(701));
    check(s.verify_member(large,big,bigmsg));
    check(big.tag==spend.inputs[0].tag);
    auto moved=large;std::swap(moved[0],moved[1]);check(!s.verify_member(moved,big,bigmsg));
    std::cout<<"PASS 512-member augmented recursion proof "<<big.proof.size()<<" bytes"<<std::endl;
    std::cout<<"PASS "<<checks<<" checks, real research proof bytes: member="<<spend.inputs[0].proof.size()
             <<" balance="<<spend.value_proof.size()<<" total elapsed_ms="
             <<std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count()<<std::endl;
    return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<std::endl;return 1;}}
