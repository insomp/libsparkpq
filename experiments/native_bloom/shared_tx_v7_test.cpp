#include "shared_tx_v7.hpp"
#include "joint_challenge.hpp"
#include <bloom/shake.h>
#include <iostream>
#include <stdexcept>

namespace m=sparkpq::shielded::v6::member;
namespace v=sparkpq::shielded::v6::values;
namespace core=sparkpq::shielded::v7::membership;
namespace nb=sparkpq::native_bloom;
namespace {
void check(bool ok,const char* why) {if(!ok)throw std::runtime_error(why);}
nb::Seed seed(size_t i) {nb::Seed s{};s[0]=i&255;s[1]=(i>>8)&255;s[2]=91;return s;}
template<class T>T expand(size_t i) {T r{};bloom::Shake256(seed(i)).squeeze(r);return r;}
nb::Seed terminal(const nb::Seed& member) {
    nb::Seed seed{};bloom::Shake256(member).squeeze(seed);return seed;
}
void exercise(size_t count) {
    nb::OfflineSuite suite(seed(11));
    const auto owner=expand<m::SpendKey>(12);
    const auto key=expand<m::NullifierKey>(13);
    const auto delta=expand<m::Diversifier>(14);
    const auto address=m::address_image(suite,m::master_image(suite,owner,key),delta);
    std::array<bloom::KeyPair,3> devices;
    for(size_t j=0;j<3;++j) devices[j]=suite.master(seed(30+j));
    m::AuthKeys auth;
    for(size_t j=0;j<2;++j) auth[j]=suite.diversify(devices[j].pk,seed(60+j));
    std::vector<m::FundedCoin> notes;
    core::Witnesses w{};
    core::Tags tags;
    core::Refresh refresh;
    for(size_t i=0;i<count;++i) {
        v::Opening old{uint8_t(i%3),1000001+i,expand<v::Blind>(71+i)}, fresh=old;
        fresh.blind=expand<v::Blind>(91+i);
        const auto c=v::commit(old);
        m::FundedCoin note;
        for(size_t j=0;j<128;++j)note.coin.commitment[j]=c[2*j]+256u*c[2*j+1];
        note.coin.key=m::note_image(suite,address,old.blind);
        for(size_t j=0;j<3;++j) note.roles[j]=suite.diversify(suite.diversify(devices[j].pk,seed(40+j)),seed(70+i*3+j));
        notes.push_back(note);
        // Include a late column so the prover follows a nonzero selector at depth one.
        size_t lane=i==count-1?2:i;
        if(lane<3 && (i==0 || i==1 || i==count-1)) {
            w[lane]={i,owner,key,delta,old,fresh,{},{}};
            auto& a=w[lane];
            a.masks.slots={0,1};
            for(size_t j=0;j<2;++j) {
                a.address_masks[j]=seed(40+j);
                a.masks.note_masks[j]=seed(70+i*3+j);
                a.masks.auth_masks[j]=seed(60+j);
            }
            tags[lane]=m::tag(suite,note,key);refresh[lane]=v::commit(fresh);
        }
    }
    const auto root=m::header_digest(notes);
    const auto base=m::ring(notes,v::Commitment{},auth);
    auto tx=seed(3),common=seed(0);
    nb::Bytes proof;
    size_t tries=0;
    while(proof.empty() && ++tries<=256) {
        try {proof=core::prove(suite,base,root,count,notes,tags,refresh,auth,w,tx,seed(1120+tries),
                        [&](const nb::Seed& h){return common=terminal(h);});}
        catch(const bloom::joint::Retry&) {}
    }
    check(!proof.empty(),"proof retry limit");
    auto accepts=[&](const nb::Bytes& body, const core::Tags& t, const core::Refresh& r, const nb::Seed& challenge){
        nb::Seed member{};
        return core::verify(suite,base,root,count,t,r,auth,tx,body,challenge,member) && terminal(member)==challenge;
    };
    check(accepts(proof,tags,refresh,common),"valid joint membership proof");
    auto other=tags;std::swap(other[0],other[1]);
    check(!accepts(proof,other,refresh,common),"reordered tags accepted");
    auto switched=refresh;std::swap(switched[0],switched[1]);
    check(!accepts(proof,tags,switched,common),"reordered refreshed commitments accepted");
    auto changed=proof;changed.back()^=1;
    check(!accepts(changed,tags,refresh,common),"altered response accepted");
    auto bad=common;bad[0]^=1;
    check(!accepts(proof,tags,refresh,bad),"independent challenge accepted");
    std::cout<<"v7 shared membership: "<<count<<" headers, "<<proof.size()<<" bytes, "<<tries<<" attempts\n";
}
}
int main() try {exercise(3);exercise(9);return 0;}
catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
