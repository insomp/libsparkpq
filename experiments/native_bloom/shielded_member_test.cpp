#include "shielded_member.hpp"
#include <bloom/shake.h>
#include <array>
#include <iostream>
#include <stdexcept>

namespace m=sparkpq::shielded::member;
namespace v=sparkpq::shielded::values;
namespace n=sparkpq::native_bloom;
namespace {
void check(bool value,const char* why) { if(!value) throw std::runtime_error(why); }
n::Seed seed(unsigned value) {
    n::Seed result{};
    result[0]=value&255;result[1]=(value>>8)&255;result[2]=42;
    return result;
}
v::Blind blind(unsigned k) {
    v::Blind b{};
    bloom::Shake256(seed(k)).squeeze(b);
    return b;
}
bloom::Poly poly(const v::Commitment& c) {
    bloom::Poly p{};
    for(size_t i=0;i<p.size();++i) p[i]=c[2*i]+256u*c[2*i+1];
    return p;
}
}

int main() try {
    n::OfflineSuite suite(seed(1));
    std::array<bloom::KeyPair,3> masters;
    for(unsigned i=0;i<3;++i) masters[i]=suite.master(seed(10+i));
    std::vector<m::FundedCoin> ledger;
    std::array<bloom::SecretKey,3> owners;
    std::array<v::Opening,3> opening{};
    for(unsigned i=0;i<3;++i) {
        owners[i]=suite.spend_key(suite.master(seed(20+i)).sk,seed(30+i));
        opening[i]={uint8_t(i),7000000u+31*i,blind(40+i)};
        m::FundedCoin note;
        note.coin={suite.public_key(owners[i]),poly(v::commit(opening[i])),{}};
        for(unsigned j=0;j<3;++j)
            note.roles[j]=suite.diversify(masters[j].pk,seed(50+3*i+j));
        ledger.push_back(std::move(note));
    }
    constexpr size_t i=1;
    const auto nonce=m::tag(suite,ledger[i],owners[i]);
    check(nonce!=m::tag(suite,ledger[0],owners[0]),"same nullifier on distinct notes");
    auto refreshed=opening[i];refreshed.blind=blind(71);
    const auto cm=v::commit(refreshed);
    check(cm!=v::commit(opening[i]),"input publicly identified by unchanged commitment");

    m::Witness w{i,owners[i],opening[i],refreshed,{}};
    m::AuthKeys auth;
    const auto intent=seed(90);
    const auto root=m::header_digest(ledger);
    unsigned random=100;
    for(const auto& pair : std::array<std::array<unsigned,2>,3>{{{0,1},{2,0},{1,2}}}) {
        w.masks.slots=pair;
        for(unsigned j=0;j<2;++j) {
            w.masks.note_masks[j]=seed(50+3*i+pair[j]);
            w.masks.auth_masks[j]=seed(80+2*pair[0]+j);
            auth[j]=suite.diversify(masters[pair[j]].pk,w.masks.auth_masks[j]);
        }
        const auto body=m::sign(suite,ledger,nonce,cm,auth,w,intent,seed(random++));
        check(m::verify(suite,ledger,nonce,cm,auth,intent,body),"funded hidden member");
        check(!m::verify(suite,ledger,nonce,cm,auth,seed(91),body),"changed transaction intent");
        auto reordered=ledger;
        std::swap(reordered[0],reordered[2]);
        check(!m::verify(suite,reordered,nonce,cm,auth,intent,body),"different authenticated ordering");
        check(!m::verify(suite,ledger,nonce,cm,{auth[0],auth[0]},intent,body),"one authorization twice");
    }
    // Bypass the wallet's fail-fast comparisons. Generate a fresh transcript
    // for each deliberately false statement, using the genuine selected key,
    // blind and tracking/mask witness, then run the public verifier.
    const auto [selected,key]=m::witness(suite,ledger[i],ledger.size(),nonce,cm,auth,w);
    n::Bytes msg;
    constexpr std::string_view prefix="SparkPQ/shielded/member/opening-and-two-roles/v1";
    msg.insert(msg.end(),prefix.begin(),prefix.end());
    msg.insert(msg.end(),intent.begin(),intent.end());
    auto rejects=[&](const v::Commitment& c,const m::AuthKeys& roles,const n::Coeffs& tag,
                     size_t member_index,const char* why) {
        auto ring=m::ring(ledger,c,roles);
        const auto pp=m::parameters(suite,tag,m::depth(ledger.size()));
        auto sig=bloom::sign(pp,ring,m::statement_digest(root,ledger.size(),c,roles),
                             member_index,key,msg,seed(random++));
        check(!m::verify(suite,ledger,tag,c,roles,intent,sig.proof),why);
    };
    auto wrong=refreshed;wrong.asset=2;
    rejects(v::commit(wrong),auth,nonce,selected,"USDC redeclared as USDT");
    wrong=refreshed;++wrong.amount;
    rejects(v::commit(wrong),auth,nonce,selected,"funded value increased");
    auto wrong_roles=auth;wrong_roles[1]=suite.diversify(suite.master(seed(1200)).pk,w.masks.auth_masks[1]);
    rejects(cm,wrong_roles,nonce,selected,"policy not owned by funded note");
    auto changed_tag=nonce;changed_tag[1]=(changed_tag[1]+1)%256;
    rejects(cm,auth,changed_tag,selected,"changed nullifier");
    rejects(cm,auth,nonce,selected+1,"opening used at other funded index");

    std::cout<<"PASS shielded typed membership at index 1, all signer pairs, same-note "
                "nullifier, altered intent and ordered cover, amount/asset/role/tag/index controls\n";
    return 0;
} catch(const std::exception& e) { std::cerr<<e.what()<<"\n";return 1; }
