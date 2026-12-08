#include "shielded_note_v6.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <stdexcept>
#include <string_view>

namespace sparkpq::shielded::v6::wallet {
namespace {
constexpr std::array<uint8_t,4> magic{'S','P','N','2'};
void check(bool ok,const char* message) {if(!ok) throw std::invalid_argument(message);}
} // namespace
void validate_shielded_note(const FundedCoin& f) {
    auto key=[](const Coeffs& k){
        return k.size()==2*bloom::D && std::all_of(k.begin(),k.end(),[](auto x){return x<bloom::P;}) &&
            std::any_of(k.begin(),k.end(),[](auto x){return x!=0;});
    };
    check(key(f.coin.key) && f.coin.note.size()==shielded_ciphertext_bytes,"shielded note owner or size");
    for(size_t i=0;i<3;++i) {
        check(key(f.roles[i]) && f.roles[i]!=f.coin.key,"shielded role key");
        for(size_t j=0;j<i;++j)check(f.roles[i]!=f.roles[j],"duplicate shielded role");
    }
    for(auto x:f.coin.commitment)check(x<bloom::P,"noncanonical shielded commitment");
}
Seed shielded_wallet_domain(const Seed& chain) {
    constexpr std::string_view domain="SparkPQ/shielded/three-assets/diversified/v6";
    Bytes input(domain.begin(),domain.end());
    input.insert(input.end(),chain.begin(),chain.end());
    Seed seed{};
    bloom::Shake256(input).squeeze(seed);
    return seed;
}
values::Blind bootstrap_blind(const Seed& chain,const FundedCoin& note,uint8_t asset) {
    check(asset<3 && note.coin.note.size()>=kem_bytes,"invalid bootstrap note");
    constexpr std::string_view domain="SparkPQ/v6/public-issuance-blind";
    Bytes input(domain.begin(),domain.end());
    input.insert(input.end(),chain.begin(),chain.end());
    input.push_back(asset);
    input.insert(input.end(),note.coin.note.begin(),note.coin.note.begin()+kem_bytes);
    values::Blind result{};
    bloom::Shake256(input).squeeze(result);
    return result;
}
bool verify_bootstrap_note(const Seed& chain,const FundedCoin& note,uint8_t asset,uint64_t amount) noexcept {
    if(asset>=3 || amount==0)return false;
    try {
        validate_shielded_note(note);
        const auto expected=values::commit({asset,amount,bootstrap_blind(chain,note,asset)});
        for(size_t i=0;i<note.coin.commitment.size();++i) {
            const auto word=uint16_t(expected[2*i])|(uint32_t(expected[2*i+1])<<8);
            if(note.coin.commitment[i]!=word)return false;
        }
        return true;
    }catch(const std::exception&){return false;}
}
Bytes encode_shielded_note(const FundedCoin& f) {
    validate_shielded_note(f);
    Bytes bytes(magic.begin(),magic.end());
    bytes.reserve(shielded_note_bytes);
    auto words=[&](const auto& poly) {
        for(auto x:poly) {bytes.push_back(uint8_t(x));bytes.push_back(uint8_t(x>>8));}
    };
    words(f.coin.key);
    words(f.coin.commitment);
    for(const auto& role:f.roles) words(role);
    bytes.insert(bytes.end(),f.coin.note.begin(),f.coin.note.end());
    return bytes;
}
FundedCoin decode_shielded_note(const Bytes& bytes) {
    check(bytes.size()==shielded_note_bytes && std::equal(magic.begin(),magic.end(),bytes.begin()),"SPN2 note framing");
    FundedCoin f;
    f.coin.key.resize(2*bloom::D);
    size_t pos=magic.size();
    auto read=[&](auto& poly) {
        for(auto& x:poly) {x=uint16_t(bytes[pos])|(uint16_t(bytes[pos+1])<<8);pos+=2;}
    };
    read(f.coin.key);read(f.coin.commitment);
    for(auto& role:f.roles){role.resize(2*bloom::D);read(role);}
    f.coin.note.assign(bytes.begin()+pos,bytes.end());
    validate_shielded_note(f);
    return f;
}
}
