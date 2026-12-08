#include "shielded_scale_v6.hpp"
#include "shielded_member_v8.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace v6 = sparkpq::shielded::v6;
namespace m = v6::member;
namespace v = v6::values;

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

// Rebuild full secret vectors directly, independently of the catalogue's
// additive public-image construction.
template<class Packed> Packed full_witness(size_t index, uint8_t label) {
    constexpr std::string_view domain = "SparkPQ/shielded/v6/benchmark/digits";
    Packed value{};
    for (size_t j=0; j<3; ++j) {
        m::Bytes input(domain.begin(),domain.end());
        input.insert(input.end(), {label,uint8_t(j),uint8_t(index>>(8*j))});
        m::Seed seed{};
        bloom::Shake256(input).squeeze(seed);
        const size_t lo=j*value.size()/3, hi=(j+1)*value.size()/3;
        bloom::Shake256(seed).squeeze(std::span(value).subspan(lo,hi-lo));
    }
    return value;
}

int main() {
    m::OfflineSuite suite(m::Seed{17});
    m::Witness witness{};
    witness.index=0;
    witness.spending[0]=9; witness.nk[0]=10; witness.delta[0]=3;
    witness.original={1,23001,{11}};
    witness.refreshed={1,23001,{21}};
    witness.masks={{0,2},{m::Seed{28},m::Seed{29}},{m::Seed{30},m::Seed{31}}};
    witness.address_masks={m::Seed{26},m::Seed{27}};

    m::FundedCoin funded;
    const auto master=m::master_image(suite,witness.spending,witness.nk);
    const auto addr=m::address_image(suite,master,witness.delta);
    funded.coin.key=m::note_image(suite,addr,witness.original.blind);
    const auto c0=v::commit(witness.original), fresh=v::commit(witness.refreshed);
    for (size_t j=0;j<funded.coin.commitment.size();++j)
        funded.coin.commitment[j]=c0[2*j]+(uint16_t(c0[2*j+1])<<8);
    m::AuthKeys keys;
    for (size_t j=0; j<3; ++j) {
        const auto session_master=suite.master(m::Seed{uint8_t(4+j)}).pk;
        const auto role_addr=suite.diversify(session_master,witness.address_masks[j/2]);
        funded.roles[j]=suite.diversify(role_addr,witness.masks.note_masks[j/2]);
        if (j!=1) keys[j/2]=suite.diversify(session_master,witness.masks.auth_masks[j/2]);
    }
    v6::scale::Population population(suite,{funded},2);
    std::vector<m::FundedCoin> ledger;
    for (size_t i=0;i<population.size();++i) ledger.push_back(population.header(i));
    check(ledger.size()==512 && population.digest()==m::header_digest(ledger),"canonical v6 header digest");

    for (size_t i : {1u,257u,511u}) {
        const auto spending=full_witness<m::SpendKey>(i,0);
        const auto nk=full_witness<m::NullifierKey>(i,1);
        const auto delta=full_witness<m::Diversifier>(i,2);
        const auto blind=full_witness<v::Blind>(i,3);
        const uint8_t low=uint8_t(i);
        const auto public_master=m::master_image(suite,spending,nk);
        check(m::note_image(suite,m::address_image(suite,public_master,delta),blind)==ledger[i].coin.key,
              "structured header must open to v6 spending, nullifier, diversifier and shared blind");
        const auto cm=v::commit({uint8_t(low%3),uint64_t(low)+1,blind});
        for (size_t j=0;j<ledger[i].coin.commitment.size();++j)
            check(ledger[i].coin.commitment[j]==uint32_t(cm[2*j]+(uint16_t(cm[2*j+1])<<8)),
                  "structured typed commitment must open in both rows");
    }

    auto dense=m::ring(ledger,fresh,keys), accelerated=population.ring(fresh,keys);
    std::vector<uint16_t> phi(8*dense.nd);
    bloom::Shake128 rng(m::Seed{99});
    for (auto& x:phi) x=rng.uniform_mod(bloom::P);
    check(accelerated.source->first_fold(phi)==bloom::fold_step(phi,dense.coeffs,dense.nd),
          "v6 full-field first fold must match all materialized columns");
    const auto nullifier=m::tag(suite,funded,witness.nk);
    const auto prove=[&](const auto& ring) {
        return m::sign_ring(suite,ring,population.digest(),ledger.size(),funded,nullifier,
                            fresh,keys,witness,m::Seed{41},m::Seed{42});
    };
    const auto proof=prove(accelerated);
    check(proof==prove(dense),"deterministic dense and structured proof mismatch");
    check(m::verify(suite,ledger,nullifier,fresh,keys,m::Seed{41},proof),
          "canonical dense verifier must accept the structured proof");
    // The one-input suite shares its terminal challenge with the authorization
    // and value arguments. The enclosing verifier reconstructs the full hash.
    namespace one = sparkpq::shielded::v8::membership;
    const m::Seed intent{70};
    auto challenge=[](const m::Seed& member) {
        m::Seed digest{};
        bloom::Shake256(member).squeeze(digest);
        return digest;
    };
    m::Seed common{};
    m::Bytes response;
    for(unsigned i=1;i<=128 && response.empty();++i) {
        try {
            response=one::prove(suite,accelerated,population.digest(),ledger.size(),funded,
                nullifier,fresh,keys,witness,intent,m::Seed{uint8_t(i)},[&](const m::Seed& member){
                    return common=challenge(member);
                });
        } catch(const bloom::joint::Retry&) {}
    }
    check(!response.empty(),"one-input membership retry limit");
    auto accepts=[&](const m::Seed& context,const m::Commitment& refresh,const m::AuthKeys& roles) {
        m::Seed member{};
        return one::verify(suite,dense,population.digest(),ledger.size(),nullifier,refresh,
                           roles,context,response,common,member) && challenge(member)==common;
    };
    check(accepts(intent,fresh,keys),"one-input accelerated proof failed dense validation");
    check(!accepts(m::Seed{71},fresh,keys),"one-input proof reused with another intent");
    auto other_roles=keys;
    std::swap(other_roles[0],other_roles[1]);
    check(!accepts(intent,fresh,other_roles),"one-input proof reused with reordered signers");
    auto other_fresh=fresh;
    other_fresh[2*bloom::D]^=1;
    check(!accepts(intent,other_fresh,keys),"one-input proof reused with changed commitment");
    m::Seed legacy_member{};
    bool legacy_replay=bloom::joint::detail::verify_with_challenge(common,legacy_member,[&] {
        return m::verify_ring(suite,dense,population.digest(),ledger.size(),nullifier,
                              fresh,keys,intent,response);
    },true);
    check(!legacy_replay || challenge(legacy_member)!=common,"cross-suite member replay");
    std::cout << "v8 one-input membership: streamed proof verified on the dense set; changed intent, "
                 "signer order, refresh and cross-suite replay rejected\n";
    ledger[1].coin.commitment[bloom::D]=(ledger[1].coin.commitment[bloom::D]+1)%bloom::P;
    check(!m::verify(suite,ledger,nullifier,fresh,keys,m::Seed{41},proof),
          "changing the unselected second commitment row must invalidate the proof");
    std::cout << "512 distinct v6 notes, 4096 role columns, 16 rows: openings, digest, exact fold, "
                 "deterministic proof, independent dense verification and changed C1 checked\n";
}
