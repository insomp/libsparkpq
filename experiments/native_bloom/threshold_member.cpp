#include "threshold_member_internal.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <set>
#include <stdexcept>
#include <string_view>

namespace sparkpq::native_bloom::threshold {
namespace {
using bloom::D;
using bloom::P;
using bloom::Poly;
using bloom::PolyVec;
constexpr size_t rows = 14;
constexpr size_t max_columns = 64;
constexpr size_t prefix_polys = OFFLINE_PREFIX_POLYS + 4 * OFFLINE_MASK;
constexpr std::array<std::array<unsigned,2>,6> pairs{{{0,1},{0,2},{1,0},{1,2},{2,0},{2,1}}};

void require(bool valid, const char* reason) {
    if (!valid) throw std::invalid_argument(reason);
}

bool valid_key(const Coeffs& key) {
    return key.size()==2*D &&
           std::all_of(key.begin(),key.end(),[](auto x){return x<P;}) &&
           std::any_of(key.begin(),key.end(),[](auto x){return x!=0;});
}

uint16_t difference(uint16_t x, uint16_t y) {
    return static_cast<uint16_t>((uint32_t(P)+x-y)%P);
}

Seed parameters_seed(const OfflineSuite& suite) {
    constexpr std::string_view label="SparkPQ/threshold/funded-member/v3";
    Bytes bytes(label.begin(),label.end());
    bytes.insert(bytes.end(),suite.seed().begin(),suite.seed().end());
    Seed seed{};
    bloom::Shake256(bytes).squeeze(seed);
    return seed;
}

Bytes transcript(const AuthKeys& auth, const Bytes& message) {
    constexpr std::string_view label="SparkPQ/threshold/funded-member/context/v3";
    Bytes bytes(label.begin(),label.end());
    // Both keys have fixed width. The remaining bytes are the canonical spend intent.
    for (const auto& key:auth) {
        for (auto x:key) {
            bytes.push_back(uint8_t(x));
            bytes.push_back(uint8_t(x>>8));
        }
    }
    bytes.insert(bytes.end(),message.begin(),message.end());
    return bytes;
}

} // namespace

bloom::Ring MemberBuilder::ring(const OfflineSuite& suite, const std::vector<FundedCoin>& cover,
                      const Input& input, const AuthKeys& auth) {
    require(!cover.empty() && cover.size()<=max_funded_records,"threshold funded cover");
    require(valid_key(auth[0]) && valid_key(auth[1]) && auth[0]!=auth[1],"threshold authorization keys");
    require(std::all_of(input.refreshed.begin(),input.refreshed.end(),[](auto x){return x<P;}),
            "threshold refreshed commitment");
    bloom::Ring ring{rows*D,{}};
    ring.coeffs.reserve(max_columns*ring.nd);
    std::set<Coeffs> keys;
    std::set<OfflineNonce> nonces;
    for (const auto& record:cover) {
        require(suite.values().valid_coin(record.coin) && keys.insert(record.coin.key).second,
                "invalid or duplicated threshold coin");
        const auto nonce=suite.nonce(record.coin.key);
        require(nonces.insert(nonce).second,"duplicate threshold nonce");
        for (const auto& key:record.roles) require(valid_key(key),"threshold funded policy key");
        require(record.roles[0]!=record.roles[1] && record.roles[0]!=record.roles[2] &&
                record.roles[1]!=record.roles[2],"duplicate threshold policy key");
        Coeffs base=record.coin.key;
        base.insert(base.end(),record.coin.commitment.begin(),record.coin.commitment.end());
        base.insert(base.end(),input.refreshed.begin(),input.refreshed.end());
        for (uint8_t byte:nonce) {
            for (unsigned bit=0;bit<8;++bit) base.push_back((byte>>bit)&1u);
        }
        for (const auto& pair:pairs) {
            ring.coeffs.insert(ring.coeffs.end(),base.begin(),base.end());
            for (size_t slot=0;slot<2;++slot) {
                const auto& funded=record.roles[pair[slot]];
                for (size_t j=0;j<funded.size();++j) {
                    ring.coeffs.push_back(difference(funded[j],auth[slot][j]));
                }
            }
        }
    }
    // Padding duplicates complete funded (coin, ordered distinct role pair)
    // columns. Never admit an unrestricted padding key or an equal-role pair.
    const auto genuine=ring.coeffs.size();
    ring.coeffs.resize(max_columns*ring.nd);
    for (size_t j=genuine;j<ring.coeffs.size();++j) ring.coeffs[j]=ring.coeffs[j%genuine];
    return ring;
}

namespace {
void append_bits(Bytes& prefix, const PolyVec& values) {
    for (const auto& poly:values) for (auto x:poly) prefix.push_back(uint8_t(x));
}

void check_mask_difference(const OfflineSuite& suite, const Coeffs& funded, const Coeffs& auth,
                           const PolyVec& note_mask, const PolyVec& auth_mask) {
    for (size_t row=0;row<2;++row) {
        Poly pos{},neg{};
        for (size_t j=0;j<OFFLINE_MASK;++j) {
            const auto& m=suite.mask_matrix()[row*OFFLINE_MASK+j];
            pos=bloom::poly_add(pos,bloom::poly_mul(m,note_mask[j]));
            neg=bloom::poly_add(neg,bloom::poly_mul(m,auth_mask[j]));
        }
        for(size_t j=0;j<D;++j) {
            require(difference(pos[j]%P,neg[j]%P)==difference(funded[row*D+j],auth[row*D+j]),
                    "authorization key does not open the selected funded role");
        }
    }
}
}

bloom::PublicParams MemberBuilder::parameters(const OfflineSuite& suite, offline_circuit::Circuit& circuit) {
    const size_t width=(circuit.bits.size()+D-1)/D;
    const auto seed=parameters_seed(suite);
    auto pp=suite.parameters(std::move(circuit.equations),width,rows,&seed);
    for (size_t slot=0;slot<2;++slot) {
        const size_t col=OFFLINE_PREFIX_POLYS+2*slot*OFFLINE_MASK;
        for(size_t row=0;row<2;++row) {
            const size_t offset=(10+2*slot+row)*width;
            for(size_t j=0;j<OFFLINE_MASK;++j) {
                const auto& m=suite.mask_matrix()[row*OFFLINE_MASK+j];
                Poly negative{};
                for (size_t k=0;k<D;++k) negative[k]=difference(0,m[k]);
                pp.A[offset+col+j]=m;
                pp.Ah[offset+col+j]=bloom::to_ntt(m);
                pp.A[offset+col+OFFLINE_MASK+j]=negative;
                pp.Ah[offset+col+OFFLINE_MASK+j]=bloom::to_ntt(negative);
            }
        }
    }
    return pp;
}
Bytes MemberBuilder::note_prefix(const OfflineSuite& suite,const SpendWitness& witness,const Input& input) {
    return suite.member_prefix(witness,input);
}

Bytes MemberBuilder::prove(const OfflineSuite& suite,const bloom::Ring& ring,size_t column,Bytes prefix,
                           const Input& input,const AuthKeys& auth,const Bytes& message,const Seed& randomness) {
    require(column<ring.size(),"threshold proof column");
    require(prefix.size()==prefix_polys*D,"threshold witness layout");
    auto circuit=offline_circuit::build(std::move(prefix),0,OFFLINE_NONCE_POLY*D,OFFLINE_RESULT_POLY*D);
    require(offline_circuit::satisfied(circuit),"threshold nullifier circuit");
    auto pp=MemberBuilder::parameters(suite,circuit);
    circuit.bits.resize(pp.prm.m*D);
    auto sig=bloom::sign(pp,ring,bloom::ring_digest(ring),column,bloom::SecretKey{std::move(circuit.bits)},
                         transcript(auth,message),randomness);
    require(sig.tag==input.tag && sig.proof.size()<=member_proof_limit,"threshold membership proof");
    return std::move(sig.proof);
}

Bytes sign_member(const OfflineSuite& suite,const std::vector<FundedCoin>& cover,
                  const SpendWitness& witness,const Input& input,const AuthKeys& auth,
                  const MaskWitness& masks,const Bytes& message,const Seed& randomness) {
    auto ring=MemberBuilder::ring(suite,cover,input,auth);
    require(witness.index<cover.size(),"threshold coin index");
    const auto& record=cover[witness.index];
    require(witness.owner.coin.key==record.coin.key &&
            witness.owner.coin.commitment==record.coin.commitment &&
            witness.owner.coin.note==record.coin.note,"threshold funded coin/opening mismatch");
    const auto pair=std::find(pairs.begin(),pairs.end(),masks.slots);
    require(pair!=pairs.end(),"two distinct threshold roles required");
    auto prefix=MemberBuilder::note_prefix(suite,witness,input);
    for (size_t slot=0;slot<2;++slot) {
        const auto note_mask=suite.mask_polynomials(masks.note_masks[slot]);
        const auto auth_mask=suite.mask_polynomials(masks.auth_masks[slot]);
        check_mask_difference(suite,record.roles[masks.slots[slot]],auth[slot],note_mask,auth_mask);
        append_bits(prefix,note_mask);
        append_bits(prefix,auth_mask);
    }
    const size_t column=witness.index*pairs.size()+size_t(pair-pairs.begin());
    return MemberBuilder::prove(suite,ring,column,std::move(prefix),input,auth,message,randomness);
}

bool verify_member(const OfflineSuite& suite,const std::vector<FundedCoin>& cover,const Input& input,
                   const AuthKeys& auth,const Bytes& message) {
    if(input.tag.size()!=2*D || std::any_of(input.tag.begin(),input.tag.end(),[](auto x){return x>3;}) ||
       input.proof.empty() || input.proof.size()>member_proof_limit) return false;
    try {
        const auto ring=MemberBuilder::ring(suite,cover,input,auth);
        auto circuit=offline_circuit::build(Bytes(prefix_polys*D),0,OFFLINE_NONCE_POLY*D,OFFLINE_RESULT_POLY*D);
        const auto pp=MemberBuilder::parameters(suite,circuit);
        return bloom::verify(pp,ring,bloom::ring_digest(ring),transcript(auth,message),
                             {input.tag,input.proof});
    } catch (const std::exception&) {
        return false;
    }
}
}
