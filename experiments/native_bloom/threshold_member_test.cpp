#include "threshold_member_internal.hpp"
#include <iostream>
#include <stdexcept>

namespace n = sparkpq::native_bloom;
namespace t = n::threshold;

namespace {
n::Seed test_seed(unsigned i) {
    n::Seed seed{};
    seed[0]=uint8_t(i);
    seed[1]=0x9b;
    return seed;
}

void check(bool condition,const char* message) {
    if(!condition) throw std::runtime_error(message);
}

n::Bytes raw_prefix(const n::OfflineSuite& suite,const n::SpendWitness& witness,const n::Input& input,
                    const std::array<n::Seed,2>& note_masks,const std::array<n::Seed,2>& auth_masks) {
    auto bytes=t::MemberBuilder::note_prefix(suite,witness,input);
    for(size_t slot=0;slot<2;++slot) {
        for(const auto& seed:{note_masks[slot],auth_masks[slot]}) {
            for(const auto& polynomial:suite.mask_polynomials(seed))
                for(auto x:polynomial) bytes.push_back(uint8_t(x));
        }
    }
    return bytes;
}
}

int main() try {
    const n::OfflineSuite suite(test_seed(1));
    const auto tracking=suite.master(test_seed(2));
    std::vector<t::FundedCoin> records;
    std::vector<n::Owned> owners;
    // Same tracking address, separately registered policies, and equal values.
    // Only the selected ledger row can distinguish these openings.
    for(unsigned i=0;i<2;++i) {
        const auto secret=suite.spend_key(tracking.sk,test_seed(10+i));
        const auto opening=suite.values().blind(1000,test_seed(12+i));
        const n::Coin coin{suite.public_key(secret),suite.values().commit(opening),{3,1,uint8_t(i)}};
        t::Policy roles;
        for(unsigned j=0;j<3;++j) {
            const auto role=suite.master(test_seed(20+3*i+j));
            roles[j]=suite.diversify(role.pk,test_seed(30+3*i+j));
        }
        records.push_back({coin,roles});
        owners.push_back({coin,opening,secret});
    }
    const n::SpendWitness witness{0,owners[0],suite.values().blind(1000,test_seed(40))};
    n::Input input{suite.tag(owners[0].secret),suite.values().commit(witness.refreshed),{}};
    const n::Bytes message{'t','e','s','t'};
    const std::array<n::Seed,2> auth_masks{test_seed(50),test_seed(51)};
    const std::array<n::Seed,2> note_masks{test_seed(30),test_seed(31)};
    const t::AuthKeys valid_auth{suite.diversify(suite.master(test_seed(20)).pk,auth_masks[0]),
                                 suite.diversify(suite.master(test_seed(21)).pk,auth_masks[1])};
    // Native proving is invoked with the exact public inputs used by the honest verifier.
    // These controls deliver actual serialized proofs even for inconsistent witnesses.
    auto prove_and_verify=[&](const t::AuthKeys& auth,const std::array<n::Seed,2>& notes,
                              size_t column,unsigned randomness) {
        auto ring=t::MemberBuilder::ring(suite,records,input,auth);
        input.proof=t::MemberBuilder::prove(suite,ring,column,raw_prefix(suite,witness,input,notes,auth_masks),
                                            input,auth,message,test_seed(randomness));
        check(!input.proof.empty(),"raw prover produced no proof");
        return t::verify_member(suite,records,input,auth,message);
    };
    check(prove_and_verify(valid_auth,note_masks,0,60),"valid raw witness rejected");
    auto one_signer=valid_auth;
    one_signer[1]=suite.diversify(suite.master(test_seed(20)).pk,auth_masks[1]);
    check(one_signer[0]!=one_signer[1],"test keys collided");
    check(!prove_and_verify(one_signer,{note_masks[0],note_masks[0]},0,61),
          "one signing key under two fresh masks accepted");
    auto mixed=valid_auth;
    mixed[1]=suite.diversify(suite.master(test_seed(24)).pk,auth_masks[1]);
    check(!prove_and_verify(mixed,{note_masks[0],test_seed(34)},0,62),
          "one valid role from each of two funded policies accepted");
    check(!prove_and_verify(valid_auth,note_masks,6,63),
          "opening for first coin accepted under second coin's hidden index");

    // Even a valid legacy v2 membership proof of the embedded tracking coin
    // must fail v3 verification. The host must also isolate its funded covers.
    std::vector<n::Coin> legacy{records[0].coin,records[1].coin};
    for(unsigned i=2;i<64;++i)
        legacy.push_back(suite.values().coin(1000,test_seed(90+i),test_seed(160+i),{2}).coin);
    input.proof=suite.sign_member(legacy,witness,input,message,test_seed(70));
    check(suite.verify_member(legacy,input,message),"v2 reference proof rejected by v2");
    check(!t::verify_member(suite,records,input,valid_auth,message),"v2 proof accepted by v3");
    std::cout<<"PASS valid v3 and v2 controls, remasked single key, cross-note role mix, wrong hidden index, v2-to-v3 rejection\n";
} catch(const std::exception& e) {
    std::cerr<<e.what()<<'\n';
    return 1;
}
