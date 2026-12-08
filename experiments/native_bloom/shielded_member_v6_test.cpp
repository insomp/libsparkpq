#include "shielded_member_v6.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace m=sparkpq::shielded::v6::member;
namespace v=sparkpq::shielded::v6::values;
namespace nb=sparkpq::native_bloom;
namespace {
void check(bool ok,const char* why) {if(!ok) throw std::runtime_error(why);}
nb::Seed seed(unsigned x) {nb::Seed s{};s[0]=x&255;s[1]=x>>8;s[2]=41;return s;}
template<class T>T expand(unsigned i) {T r{};bloom::Shake256(seed(i)).squeeze(r);return r;}
std::string hex(const m::PackedTag& v) {
    constexpr char glyphs[]="0123456789abcdef";
    std::string out;for(auto c:v){out.push_back(glyphs[c>>4]);out.push_back(glyphs[c&15]);}
    return out;
}
void codec(const nb::OfflineSuite& suite) {
    m::FundedCoin example;
    example.coin.key.resize(128);
    for(size_t i=0;i<128;++i) {
        example.coin.key[i]=uint16_t(i*97%bloom::P);
        example.coin.commitment[i]=(65530+i*239)%bloom::P;
    }
    m::NullifierKey nk{};
    for(size_t i=0;i<nk.size();++i)nk[i]=uint8_t(3+7*i);
    // Independent SHAKE256, u16 rejection sampling and schoolbook negacyclic
    // multiplication vector for a nontrivial packed key.
    auto h=m::factors(example);
    const nb::Coeffs first{22724,16587,41208,15726,34884,28973};
    check(std::equal(first.begin(),first.end(),h.begin()),"Hc vector");
    auto tag=m::tag(suite,example,nk);
    auto packed=m::pack_tag(tag);
    check(hex(packed)=="8d787a18c21c64e9249d899461c494e2065c4d2129218058a9b7794f128106c94482539989c93099537408210603804c",
          "48-byte Module-LWR nullifier vector");
    check(m::unpack_tag(packed)==tag,"packed nullifier round trip");
    packed[0]|=63;bool invalid=false;
    try{(void)m::unpack_tag(packed);}catch(const std::invalid_argument&){invalid=true;}
    check(invalid,"noncanonical six-bit digit");
    example.coin.commitment.back()^=1;
    check(m::factors(example)!=h,"second row omitted from Hc");
}
}
int main() try {
    nb::OfflineSuite suite(seed(1));codec(suite);
    auto spending=expand<m::SpendKey>(2);
    auto nk=expand<m::NullifierKey>(3);
    // This diversifier produces the singleton top bucket at coefficient 63.
    auto delta=expand<m::Diversifier>(51);
    auto base=m::master_image(suite,spending,nk);
    auto address=m::address_image(suite,base,delta);
    std::array<bloom::KeyPair,3> devices;
    m::FundedCoin note;
    v::Opening original{1,120000007,expand<v::Blind>(5)},fresh=original;
    fresh.blind=expand<v::Blind>(6);
    auto cm=v::commit(original),refresh=v::commit(fresh);
    for(size_t i=0;i<128;++i)note.coin.commitment[i]=cm[2*i]+256u*cm[2*i+1];
    note.coin.key=m::note_image(suite,address,original.blind);
    for(size_t j=0;j<3;++j) {
        devices[j]=suite.master(seed(10+j));
        note.roles[j]=suite.diversify(suite.diversify(devices[j].pk,seed(20+j)),seed(30+j));
    }
    m::Witness w{0,spending,nk,delta,original,fresh,{},{}};
    const auto target=m::tag(suite,note,nk);
    check(target.back()==42,"fixture misses the singleton top bucket");
    const auto params=m::parameters(suite,target,0);
    const auto& last=params.extra.back();
    check(last.rhs==0 && last.terms.size()==11,"missing top-bucket remainder constraints");
    for(size_t j=0;j<11;++j)
        check(last.terms[j].first==(params.uniform_gate.remainders+j)*bloom::D+63 &&
              last.terms[j].second==1,"unconstrained top-bucket digit");
    const auto intent=seed(70);
    const std::vector<m::FundedCoin> notes{note};
    m::AuthKeys auth;
    for(const auto pair:std::array<std::array<unsigned,2>,2>{{{0,1},{0,2}}}) {
        w.masks.slots=pair;
        for(unsigned j=0;j<2;++j) {
            w.address_masks[j]=seed(20+pair[j]);w.masks.note_masks[j]=seed(30+pair[j]);
            w.masks.auth_masks[j]=seed(40+pair[j]);auth[j]=suite.diversify(devices[pair[j]].pk,w.masks.auth_masks[j]);
        }
        auto body=m::sign(suite,notes,target,refresh,auth,w,intent,seed(80+pair[1]));
        check(m::verify(suite,notes,target,refresh,auth,intent,body),"honest selected note");
        auto changed=target;changed[0]=(changed[0]+1)%43;
        check(!m::verify(suite,notes,changed,refresh,auth,intent,body),"changed public tag");
        check(!m::verify(suite,notes,target,refresh,auth,seed(71),body),"changed intent");
    }
    auto [index,secret]=m::witness(suite,note,1,target,refresh,auth,w);
    const auto root=m::header_digest(notes);
    constexpr std::string_view domain="SparkPQ/shielded/member/opening-and-two-roles/v6";
    nb::Bytes message(domain.begin(),domain.end());message.insert(message.end(),intent.begin(),intent.end());
    unsigned rnd=100;
    auto rejects=[&](const bloom::SecretKey& sk,const nb::Coeffs& tag,const v::Commitment& refreshed,const char* why) {
        auto ring=m::ring(notes,refreshed,auth);auto pp=m::parameters(suite,tag,0);
        auto sig=bloom::sign(pp,ring,m::statement_digest(root,1,refreshed,auth),index,sk,message,seed(rnd++));
        check(!m::verify(suite,notes,tag,refreshed,auth,intent,sig.proof),why);
    };
    auto alt=secret;
    alt.field_messages[7][63]=(alt.field_messages[7][63]+1)%bloom::P;
    rejects(alt,target,refresh,"selected Hc field substitution");
    alt=secret;alt.s[12*bloom::D]^=1;
    rejects(alt,target,refresh,"independent nullifier-key substitution");
    alt=secret;alt.s[params.uniform_gate.remainders*bloom::D+63]^=1;
    rejects(alt,target,refresh,"singleton top bucket admitted a nonzero remainder");
    auto changed=refresh;changed[128]^=1;
    rejects(secret,target,changed,"second commitment row substitution");
    changed=v::commit(v::Opening{2,fresh.amount,fresh.blind});
    rejects(secret,target,changed,"redeclaration of external asset");
    std::cout<<"PASS v6 coefficient-uniform Hc, 48-byte nullifier, two-row refresh, independent key and funded role pairs\n";
    return 0;
} catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
