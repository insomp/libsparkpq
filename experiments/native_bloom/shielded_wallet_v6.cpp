#include "shielded_wallet_v6.hpp"
#include "shielded_index_v6.hpp"
#include <bloom/shake.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <algorithm>
#include <fstream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string_view>

namespace sparkpq::shielded::v6::wallet {
namespace {
using Span=std::span<const uint8_t>;
using CipherCtx=std::unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)>;
void require(bool ok,const char* message){if(!ok)throw std::invalid_argument(message);}
template<class T> struct Wipe { T& x; ~Wipe(){OPENSSL_cleanse(x.data(),x.size());} };
template<class T> void append(Bytes& b,const T& x){b.insert(b.end(),x.begin(),x.end());}
void word(Bytes& b,uint64_t n,unsigned width) {
    for(unsigned i=0;i<width;++i)b.push_back(uint8_t(n>>(8*i)));
}
uint64_t number(Span x) {
    require(x.size()<=8,"field width");
    uint64_t r=0;
    for(size_t i=0;i<x.size();++i)r|=uint64_t(x[i])<<(8*i);
    return r;
}
template<size_t N> std::array<uint8_t,N> derive_bytes(std::string_view label,std::initializer_list<Span> fields) {
    constexpr std::string_view domain="SparkPQ/v6/wallet/";
    size_t length=domain.size()+1+label.size();for(auto f:fields)length+=4+f.size();
    Bytes b;b.reserve(length);append(b,domain);Wipe wipe{b};
    b.push_back(uint8_t(label.size()));append(b,label);
    for(auto f:fields){word(b,f.size(),4);append(b,f);}
    std::array<uint8_t,N> r{};bloom::Shake256(b).squeeze(r);return r;
}
template<size_t N> std::array<uint8_t,N> derive_nonzero(std::string_view label,const Seed& chain,const Seed& root) {
    auto value=derive_bytes<N>(label,{chain,root});
    for(uint32_t retry=1;std::all_of(value.begin(),value.end(),[](auto x){return x==0;});++retry){
        require(retry!=0,"exhausted nonzero key derivation");
        Bytes sequence;word(sequence,retry,4);
        value=derive_bytes<N>("retry-nonzero",{Span(reinterpret_cast<const uint8_t*>(label.data()),label.size()),chain,root,sequence});
    }
    return value;
}
dk::D counter(uint32_t i) {
    require(i<address_limit,"published address cap");
    dk::D b{};for(unsigned j=0;j<4;++j)b[j]=uint8_t(i>>(8*j));return b;
}
dk::D permute(const Incoming& v,const dk::D& x,bool forward) {
    auto key=derive_bytes<32>("diversifier-permutation",{v.chain,v.kdiv});Wipe wipe{key};
    CipherCtx ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);int len=0,end=0;
    dk::D r{};std::array<uint8_t,16> final{};
    require(bool(ctx) && EVP_CipherInit_ex(ctx.get(),EVP_aes_256_ecb(),nullptr,key.data(),nullptr,forward?1:0)==1 &&
          EVP_CIPHER_CTX_set_padding(ctx.get(),0)==1 &&
          EVP_CipherUpdate(ctx.get(),r.data(),&len,x.data(),16)==1 && len==16 &&
          EVP_CipherFinal_ex(ctx.get(),final.data(),&end)==1 && !end,"diversifier permutation");
    return r;
}
owner::Diversifier delta(const Incoming& v,const dk::D& index) {
    return derive_bytes<96>("address-ownership-mask",{v.chain,v.kdiv,index});
}
Seed addr_role(const Incoming& v,const dk::D& index,uint8_t slot) {
    return derive_bytes<32>("address-role-mask",{v.chain,v.kdiv,index,Span(&slot,1)});
}
Seed note_role(const Seed& m,const Seed& chain,uint8_t slot) {
    return derive_bytes<32>("payment-role-mask",{chain,m,Span(&slot,1)});
}
void packed_key(Bytes& b,const Coeffs& key) {
    require(key.size()==2*bloom::D && std::any_of(key.begin(),key.end(),[](auto x){return x!=0;}),"invalid public key");
    for(auto x:key){require(x<bloom::P,"noncanonical public key");word(b,x,2);}
}
Coeffs unpack_key(Span bytes) {
    require(bytes.size()==256,"public key width");Coeffs key;key.reserve(2*bloom::D);
    for(size_t i=0;i<bytes.size();i+=2){
        auto w=uint16_t(number(bytes.subspan(i,2)));require(w<bloom::P,"noncanonical public key");key.push_back(w);
    }
    require(std::any_of(key.begin(),key.end(),[](auto x){return x!=0;}),"empty public key");
    return key;
}
void check_roles(const Policy& roles) {
    require(roles[0]!=roles[1] && roles[1]!=roles[2] && roles[0]!=roles[2],"duplicate roster key");
}
Bytes load(const std::filesystem::path& file,size_t exact) {
    require(std::filesystem::file_size(file)==exact,"wallet key length");
    std::ifstream f(file,std::ios::binary);Bytes r(exact);
    require(bool(f.read(reinterpret_cast<char*>(r.data()),r.size())),"wallet key inaccessible");return r;
}
Bytes aad(const Seed& chain,const FundedCoin& note) {
    Bytes b{'S','P','N','2'};append(b,chain);packed_key(b,note.coin.key);
    for(auto c:note.coin.commitment){require(c<bloom::P,"commitment word");word(b,c,2);}
    for(const auto& key:note.roles)packed_key(b,key);
    require(note.coin.note.size()>=kem_bytes+1,"missing KEM data");
    append(b,Span(note.coin.note).first(kem_bytes+1));return b;
}
Bytes aead(bool encrypt,const Seed& key,Span nonce,Span ad,Span in) {
    constexpr size_t plain=shielded_plain_bytes, tag=16;
    require(in.size()==(encrypt?plain:plain+tag),"AEAD payload width");
    Bytes out(plain+(encrypt?tag:0));CipherCtx ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);
    int n=0,tail=0;
    require(bool(ctx) && EVP_CipherInit_ex(ctx.get(),EVP_aes_256_gcm(),nullptr,key.data(),nonce.data(),encrypt?1:0)==1 &&
          EVP_CipherUpdate(ctx.get(),nullptr,&n,ad.data(),int(ad.size()))==1 &&
          EVP_CipherUpdate(ctx.get(),out.data(),&n,in.data(),plain)==1 && n==int(plain),"receipt cipher");
    if(!encrypt)require(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_SET_TAG,tag,const_cast<uint8_t*>(in.data()+plain))==1,"receipt tag");
    std::array<uint8_t,16> final{};
    if(EVP_CipherFinal_ex(ctx.get(),final.data(),&tail)!=1 || tail!=0) {
        OPENSSL_cleanse(out.data(),out.size());throw std::invalid_argument("receipt rejected");
    }
    if(encrypt)require(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_GET_TAG,tag,out.data()+plain)==1,"receipt tag");
    return out;
}
void assign_commitment(FundedCoin& f,const values::Opening& o) {
    const auto c=values::commit(o);
    for(size_t j=0;j<f.coin.commitment.size();++j)f.coin.commitment[j]=number(Span(c).subspan(2*j,2));
}
values::Blind payment_blind(const Seed& chain,const Seed& m) {
    return derive_bytes<128>("payment-blind",{chain,m});
}
void check_terms(uint8_t asset,uint64_t amount,bool issuance){
    require(asset<3,"asset code");
    if(issuance)require(amount==(asset==2?80'000'000:100'000'000),"bootstrap denomination");
}
} // namespace

Incoming::~Incoming(){OPENSSL_cleanse(z.data(),z.size());OPENSSL_cleanse(kdiv.data(),kdiv.size());}
FullView::~FullView(){OPENSSL_cleanse(nk.data(),nk.size());}
Wallet::~Wallet(){OPENSSL_cleanse(spending.data(),spending.size());}
Payment::~Payment(){OPENSSL_cleanse(opening.blind.data(),opening.blind.size());}
ViewingKey::~ViewingKey(){if(nk)OPENSSL_cleanse(nk->data(),nk->size());}
Receipt::~Receipt(){
    OPENSSL_cleanse(opening.blind.data(),opening.blind.size());OPENSSL_cleanse(delta.data(),delta.size());
    for(auto& mask:masks)OPENSSL_cleanse(mask.data(),mask.size());
    for(auto& mask:address_masks)OPENSSL_cleanse(mask.data(),mask.size());
    if(!memo.empty())OPENSSL_cleanse(memo.data(),memo.size());
}

Wallet derive(const OfflineSuite& suite,const Seed& chain,const Seed& root,const Policy& roles) {
    check_roles(roles);Wallet w{};
    w.spending=derive_nonzero<96>("owner-spend",chain,root);
    w.view.nk=derive_nonzero<64>("nullifier-secret",chain,root);
    auto& v=w.view.incoming;v.chain=chain;v.roles=roles;
    v.z=derive_bytes<32>("kyber-secret",{chain,root});v.kdiv=derive_bytes<32>("diversifier-key",{chain,root});
    v.Q=owner::master_image(suite,w.spending,w.view.nk);
    return w;
}
Wallet load_wallet(const OfflineSuite& suite,const Seed& chain,const std::filesystem::path& dir) {
    auto raw=load(dir/"tracking.seed",32);Wipe wipe{raw};Seed root{};Wipe wipe_root{root};
    std::copy(raw.begin(),raw.end(),root.begin());
    const auto roster=load(dir/"base-roster.bin",3*256);Policy roles;
    for(size_t i=0;i<3;++i)roles[i]=unpack_key(Span(roster).subspan(i*256,256));
    auto wallet=derive(suite,chain,root,roles);
    registry::read(suite,wallet.view.incoming,dir);return wallet;
}
Address address(const OfflineSuite& suite,const Incoming& v,uint32_t i) {
    auto index=counter(i);Address a{};a.chain=v.chain;a.d=permute(v,index,true);
    auto noise=derive_bytes<32>("address-kyber-noise",{v.chain,v.kdiv,index});Wipe wipe{noise};
    a.t=dk::public_key(v.z,noise,a.d);
    a.Q=owner::address_image(suite,v.Q,delta(v,index));
    for(uint8_t j=0;j<3;++j)a.roles[j]=suite.diversify(v.roles[j],addr_role(v,index,j));
    return a;
}
Bytes encode_address(const Address& a) {
    require(dk::canonical(a.t),"noncanonical Kyber key");
    Bytes b{'S','P','A','6'};append(b,a.chain);append(b,a.d);append(b,a.t);packed_key(b,a.Q);
    check_roles(a.roles);for(const auto& key:a.roles)packed_key(b,key);
    append(b,derive_bytes<32>("descriptor-checksum",{b}));return b;
}
Address decode_address(const Bytes& b) {
    constexpr size_t body=4+32+16+1152+256+3*256;
    require(b.size()==body+32 && std::string_view(reinterpret_cast<const char*>(b.data()),4)=="SPA6","v6 descriptor");
    auto hash=derive_bytes<32>("descriptor-checksum",{Span(b).first(body)});
    require(CRYPTO_memcmp(hash.data(),b.data()+body,32)==0,"v6 descriptor checksum");Address a;
    std::copy_n(b.begin()+4,32,a.chain.begin());std::copy_n(b.begin()+36,16,a.d.begin());
    std::copy_n(b.begin()+52,1152,a.t.begin());
    require(dk::canonical(a.t),"noncanonical Kyber key");
    a.Q=unpack_key(Span(b).subspan(1204,256));
    for(size_t j=0;j<3;++j)a.roles[j]=unpack_key(Span(b).subspan(1460+256*j,256));
    check_roles(a.roles);return a;
}

Bytes encode_view(const Incoming& v,const owner::NullifierKey* nk) {
    Bytes bytes{'S','V','K','6',uint8_t(nk!=nullptr)};
    append(bytes,v.chain);append(bytes,v.z);append(bytes,v.kdiv);
    packed_key(bytes,v.Q);check_roles(v.roles);
    for(const auto& r:v.roles)packed_key(bytes,r);
    if(nk)append(bytes,*nk);
    append(bytes,derive_bytes<32>("view-checksum",{bytes}));
    append(bytes,registry::encode(v));return bytes;
}
ViewingKey decode_view(const Bytes& b) {
    constexpr size_t prefix=5+3*32+4*256;
    require(b.size()>=prefix+32 && std::string_view(reinterpret_cast<const char*>(b.data()),4)=="SVK6","view key encoding");
    const bool full=b[4]==1;
    const size_t base=prefix+32+(full?64:0);
    require(b[4]<=1 && b.size()>=base && b.size()<=base+registry::maximum_bytes,"invalid view class");
    auto digest=derive_bytes<32>("view-checksum",{Span(b).first(base-32)});
    require(CRYPTO_memcmp(digest.data(),b.data()+base-32,32)==0,"view key checksum");
    ViewingKey k{};auto& v=k.incoming;
    std::copy_n(b.begin()+5,32,v.chain.begin());std::copy_n(b.begin()+37,32,v.z.begin());
    std::copy_n(b.begin()+69,32,v.kdiv.begin());v.Q=unpack_key(Span(b).subspan(101,256));
    for(size_t j=0;j<3;++j)v.roles[j]=unpack_key(Span(b).subspan(357+256*j,256));
    check_roles(v.roles);if(full){k.nk.emplace();std::copy_n(b.begin()+prefix,64,k.nk->begin());}
    if(b.size()>base)v.issued=registry::decode(v,Span(b).subspan(base));
    return k;
}
Payment pay(const OfflineSuite& suite,const Address& a,uint8_t asset,uint64_t amount,bool issuance,const Bytes& memo) {
    check_terms(asset,amount,issuance);require(memo.size()<=31,"memo exceeds 31 bytes");Payment p{};
    Seed m{};Wipe wipe_m{m};require(RAND_priv_bytes(m.data(),m.size())==1,"secure sender randomness");
    const auto ct=dk::encrypt(a.t,a.d,m);
    const auto tag=derive_bytes<1>("view-tag",{a.chain,m});
    append(p.note.coin.note,ct);append(p.note.coin.note,tag);
    p.opening={asset,amount,issuance?bootstrap_blind(a.chain,p.note,asset):payment_blind(a.chain,m)};
    p.note.coin.key=owner::note_image(suite,a.Q,p.opening.blind);assign_commitment(p.note,p.opening);
    for(uint8_t j=0;j<3;++j)p.note.roles[j]=suite.diversify(a.roles[j],note_role(m,a.chain,j));
    Bytes plain(a.d.begin(),a.d.end());Wipe wipe_plain{plain};
    plain.push_back(issuance);plain.push_back(asset);word(plain,amount,8);plain.push_back(uint8_t(memo.size()));
    append(plain,memo);plain.resize(shielded_plain_bytes,0);
    auto key=derive_bytes<32>("receipt-key",{a.chain,m,ct});Wipe wipe_key{key};
    auto nonce=derive_bytes<12>("receipt-nonce",{a.chain,m,ct});
    append(p.note.coin.note,aead(true,key,nonce,aad(a.chain,p.note),plain));
    return p;
}

std::optional<Receipt> scan(const OfflineSuite& suite,const Incoming& v,const FundedCoin& note) {
    try {
        validate_shielded_note(note);
        const auto b=Span(note.coin.note);
        dk::Cipher ct{};std::copy_n(b.begin(),ct.size(),ct.begin());
        auto m=dk::decrypt(v.z,ct);Wipe wipe_m{m};
        if(derive_bytes<1>("view-tag",{v.chain,m})[0]!=b[kem_bytes])return {};
        auto key=derive_bytes<32>("receipt-key",{v.chain,m,ct});Wipe wipe_key{key};
        auto nonce=derive_bytes<12>("receipt-nonce",{v.chain,m,ct});
        auto plain=aead(false,key,nonce,aad(v.chain,note),b.subspan(kem_bytes+1));Wipe wipe_plain{plain};
        dk::D d{};std::copy_n(plain.begin(),16,d.begin());
        auto idx=permute(v,d,false);
        if(std::any_of(idx.begin()+4,idx.end(),[](auto x){return x!=0;}))return {};
        uint32_t i=uint32_t(number(Span(idx).first(4)));if(i>=address_limit)return {};
        auto a=address(suite,v,i);
        auto rebuilt=dk::encrypt(a.t,d,m);
        if(CRYPTO_memcmp(rebuilt.data(),ct.data(),ct.size())!=0)return {};
        if(!std::binary_search(v.issued.begin(),v.issued.end(),i))return {};
        if(plain[16]>1 || plain[26]>31 || std::any_of(plain.begin()+27+plain[26],plain.end(),[](auto x){return x!=0;}))return {};
        const bool issued=plain[16]!=0;auto asset=plain[17];auto amount=number(Span(plain).subspan(18,8));
        check_terms(asset,amount,issued);
        Receipt r{};r.index=i;r.delta=delta(v,idx);r.opening={asset,amount,issued?bootstrap_blind(v.chain,note,asset):payment_blind(v.chain,m)};
        r.memo.assign(plain.begin()+27,plain.begin()+27+plain[26]);
        if(owner::note_image(suite,a.Q,r.opening.blind)!=note.coin.key)return {};
        FundedCoin expected{};assign_commitment(expected,r.opening);if(expected.coin.commitment!=note.coin.commitment)return {};
        for(uint8_t j=0;j<3;++j){
            r.address_masks[j]=addr_role(v,idx,j);r.masks[j]=note_role(m,v.chain,j);
            if(suite.diversify(a.roles[j],r.masks[j])!=note.roles[j])return {};
        }
        return r;
    }catch(const std::invalid_argument&){return {};}
}
Bytes encode_shielded_opening(const values::Opening& o) {
    require(o.asset<3,"opening asset");Bytes b{o.asset};word(b,o.amount,8);append(b,o.blind);return b;
}
values::Opening decode_shielded_opening(const Bytes& b) {
    require(b.size()==137 && b[0]<3,"v6 opening");values::Opening o{b[0],number(Span(b).subspan(1,8)),{}};
    std::copy_n(b.begin()+9,128,o.blind.begin());return o;
}
}
