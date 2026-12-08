#include "shielded_scale.hpp"
#include <bloom/shake.h>
#include <iostream>
#include <string_view>
#include <stdexcept>

namespace m=sparkpq::shielded::member;
namespace v=sparkpq::shielded::values;
namespace scale=sparkpq::shielded::scale;
void check(bool v,const char* msg) {if(!v)throw std::runtime_error(msg);}

int main() {
    m::OfflineSuite suite(m::Seed{17});
    m::FundedCoin real;
    auto tracking=suite.spend_key(suite.master(m::Seed{2}).sk,m::Seed{3});
    real.coin.key=suite.public_key(tracking);
    v::Opening old{1,23001,{11}},now{1,23001,{21}};
    const auto c0=v::commit(old),ref=v::commit(now);
    for(size_t j=0;j<bloom::D;++j)real.coin.commitment[j]=c0[2*j]+(c0[2*j+1]<<8);
    m::MaskWitness masks{{0,2},{m::Seed{28},m::Seed{29}},{m::Seed{30},m::Seed{31}}};
    m::AuthKeys keys;
    for(size_t j=0;j<3;++j) {
        auto k=suite.master(m::Seed{uint8_t(4+j)}).pk;
        real.roles[j]=suite.diversify(k,j==0?masks.note_masks[0]:masks.note_masks[1]);
        if(j!=1)keys[j/2]=suite.diversify(k,masks.auth_masks[j/2]);
    }
    scale::Population population(suite,{real},2);
    std::vector<m::FundedCoin> ledger;
    for(size_t i=0;i<population.size();++i)ledger.push_back(population.header(i));
    check(ledger.size()==512 && population.digest()==m::header_digest(ledger),"full canonical header digest");
    // Check the synthetic catalogue against the actual binary openings, including
    // the high digit (zero here, but its witness slice still contributes).
    for(size_t i : {size_t(1),size_t(257),size_t(511)}) {
        bloom::SecretKey sk{m::Bytes(m::nb::OFFLINE_KEY*bloom::D)};
        const auto val=uint8_t(i);
        v::Opening op{uint8_t(val%3),uint64_t(val)+1,{}};
        for(unsigned j=0;j<3;++j) {
            constexpr std::string_view d="SparkPQ/shielded/benchmark/three-digits/v1";
            m::Bytes input(d.begin(),d.end());
            input.insert(input.end(),{0,uint8_t(j),uint8_t(i>>(8*j))});
            m::Seed seed{};bloom::Shake256(input).squeeze(seed);
            const size_t lo=j*sk.s.size()/3,hi=(j+1)*sk.s.size()/3;
            bloom::Shake128(seed).squeeze(std::span(sk.s).subspan(lo,hi-lo));
            input[d.size()]=1;bloom::Shake256(input).squeeze(seed);
            bloom::Shake128(seed).squeeze(std::span(op.blind).subspan(j*64,64));
        }
        for(auto& b:sk.s)b&=1;
        auto cm=v::commit(op);
        check(suite.public_key(sk)==ledger[i].coin.key,"derived synthetic tracking witness");
        for(size_t j=0;j<bloom::D;++j)check(ledger[i].coin.commitment[j]==
            (uint16_t(cm[2*j])+(uint16_t(cm[2*j+1])<<8)),"derived synthetic typed opening");
    }
    auto dense=m::ring(ledger,ref,keys),accelerated=population.ring(ref,keys);
    std::vector<uint16_t> phi(8*dense.nd);
    bloom::Shake128 xof(m::Seed{99});for(auto& x:phi)x=xof.uniform_mod(bloom::P);
    check(accelerated.source->first_fold(phi)==bloom::fold_step(phi,dense.coeffs,dense.nd),"full exact folded table");
    m::Witness w{0,tracking,old,now,masks};
    auto t=m::tag(suite,real,tracking);
    auto prove=[&](const auto& ring){return m::sign_ring(suite,ring,population.digest(),ledger.size(),
        ledger[0],t,ref,keys,w,m::Seed{41},m::Seed{42});};
    const auto proof=prove(accelerated);
    check(proof==prove(dense),"byte-identical deterministic proof");
    check(m::verify(suite,ledger,t,ref,keys,m::Seed{41},proof),"ordinary verifier accepts benchmark proof");
    ledger[1].coin.commitment[0]=(ledger[1].coin.commitment[0]+1)%bloom::P;
    check(!m::verify(suite,ledger,t,ref,keys,m::Seed{41},proof),"tampered unselected header accepted");
    std::cout<<"512 records / 4096 columns: digest, complete first fold, deterministic proof, independent dense verifier and unselected-header tamper passed\n";
}
