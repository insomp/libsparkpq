#include "wallet.hpp"
#include "shielded_wallet.hpp"
#include "threshold_wallet.hpp"
#include <openssl/evp.h>
#ifdef SPARKPQ_USE_OQS
#include <oqs/oqs.h>
#else
#include <openssl/core_names.h>
#endif
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <algorithm>
#include <map>
#include <memory>
#include <stdexcept>
#include <string_view>

namespace sparkpq::native_bloom::wallet {
namespace {
constexpr size_t PK=1184, CT=1088, NONCE=12, AUTH=16, BODY=8+R*bloom::D/8;
constexpr size_t KEY=2*bloom::D, ADDRESS=1+64+2*KEY+PK+32, NOTE=1+CT+NONCE+BODY+AUTH;
using Wide=std::array<uint8_t,64>;
#ifdef SPARKPQ_USE_OQS
struct PKey { Bytes pk, sk; PKey()=default; PKey(PKey&&)=default; PKey(const PKey&)=delete;
    ~PKey(){if(!sk.empty())OPENSSL_cleanse(sk.data(),sk.size());} };
using Kem=std::unique_ptr<OQS_KEM,decltype(&OQS_KEM_free)>;
#else
using PKey=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
using PCtx=std::unique_ptr<EVP_PKEY_CTX,decltype(&EVP_PKEY_CTX_free)>;
#endif
using CCtx=std::unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)>;
void need(bool yes,const char* why){if(!yes)throw std::runtime_error(why);}
void append(Bytes& b,std::span<const uint8_t> s){b.insert(b.end(),s.begin(),s.end());}
void integer(Bytes& b,uint64_t n,unsigned len){for(unsigned i=0;i<len;++i)b.push_back(uint8_t(n>>(8*i)));}
uint64_t read(std::span<const uint8_t> a){uint64_t n=0;for(size_t i=0;i<a.size();++i)n|=uint64_t(a[i])<<(8*i);return n;}
bool nonzero(std::span<const uint8_t> b){return std::any_of(b.begin(),b.end(),[](auto x){return x!=0;});}
void random(std::span<uint8_t> a){need(RAND_priv_bytes(a.data(),int(a.size()))==1,"random source");}
Wide derive(std::span<const uint8_t> key,std::string_view label,const Seed& chain,const Seed& suite,uint64_t i){
    Bytes msg{'F','i','r','o','P','Q','/','w','a','l','l','e','t','/','1',0};
    msg.insert(msg.end(),label.begin(),label.end());msg.push_back(0);append(msg,chain);append(msg,suite);integer(msg,i,8);
    Wide w{};unsigned n=0;need(HMAC(EVP_sha512(),key.data(),int(key.size()),msg.data(),msg.size(),w.data(),&n)!=nullptr&&n==64,"KDF");return w;
}
Root derive32(std::span<const uint8_t> key,std::string_view label,const Seed& chain,const Seed& suite,uint64_t i){
    auto w=derive(key,label,chain,suite,i);Root out{};std::copy_n(w.begin(),32,out.begin());OPENSSL_cleanse(w.data(),w.size());return out;
}
#ifdef SPARKPQ_USE_OQS
Kem kem(){Kem k(OQS_KEM_new(OQS_KEM_alg_ml_kem_768),OQS_KEM_free);
    need(bool(k)&&k->length_public_key==PK&&k->length_secret_key==2400&&k->length_ciphertext==CT&&
         k->length_shared_secret==32&&k->length_keypair_seed==64&&k->length_encaps_seed==32,"ML-KEM suite");return k;}
PKey key_import(std::span<const uint8_t> material,bool secret){
    PKey p;auto k=kem();
    if(secret){need(material.size()==64,"KEM seed size");p.pk.resize(PK);p.sk.resize(2400);
        need(OQS_KEM_keypair_derand(k.get(),p.pk.data(),p.sk.data(),material.data())==OQS_SUCCESS,"ML-KEM derive");}
    else{need(material.size()==PK,"KEM key size");p.pk.assign(material.begin(),material.end());
         // FIPS 203 modulus check for the 768 coefficients encoded in 12 bits.
         for(size_t i=0;i<1152;i+=3){auto a=unsigned(p.pk[i])|((unsigned(p.pk[i+1])&15)<<8);
            auto b=(unsigned(p.pk[i+1])>>4)|(unsigned(p.pk[i+2])<<4);need(a<3329&&b<3329,"noncanonical KEM key");}}
    return p;
}
Bytes pub(const PKey& k){return k.pk;}
bool decaps(const PKey& key,std::span<const uint8_t> ct,Root& ss){auto k=kem();return key.sk.size()==2400&&ct.size()==CT&&OQS_KEM_decaps(k.get(),ss.data(),ct.data(),key.sk.data())==OQS_SUCCESS;}
void encaps(const PKey& key,Bytes& ct,Root& ss){
    auto k=kem();Root rnd{};random(rnd);auto status=OQS_KEM_encaps_derand(k.get(),ct.data(),ss.data(),key.pk.data(),rnd.data());OPENSSL_cleanse(rnd.data(),rnd.size());need(status==OQS_SUCCESS,"ML-KEM encapsulation");
}
#else
PKey key_import(std::span<const uint8_t> material,bool secret){
    PCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr,"ML-KEM-768",nullptr),EVP_PKEY_CTX_free);
    need(bool(ctx)&&EVP_PKEY_fromdata_init(ctx.get())==1,"ML-KEM unavailable");
    OSSL_PARAM args[]={OSSL_PARAM_construct_octet_string(secret?OSSL_PKEY_PARAM_ML_KEM_SEED:OSSL_PKEY_PARAM_PUB_KEY,const_cast<uint8_t*>(material.data()),material.size()),OSSL_PARAM_construct_end()};
    EVP_PKEY* p=nullptr;need(EVP_PKEY_fromdata(ctx.get(),&p,secret?EVP_PKEY_KEYPAIR:EVP_PKEY_PUBLIC_KEY,args)==1&&p,"ML-KEM import");
    return PKey(p,EVP_PKEY_free);
}
Bytes pub(const PKey& k){Bytes a(PK);size_t n=a.size();need(EVP_PKEY_get_raw_public_key(k.get(),a.data(),&n)==1&&n==PK,"ML-KEM public export");return a;}
bool decaps(const PKey& key,std::span<const uint8_t> ct,Root& ss){
    PCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr,key.get(),nullptr),EVP_PKEY_CTX_free);size_t n=ss.size();
    return bool(ctx)&&EVP_PKEY_decapsulate_init(ctx.get(),nullptr)==1&&EVP_PKEY_decapsulate(ctx.get(),ss.data(),&n,ct.data(),ct.size())==1&&n==ss.size();
}
void encaps(const PKey& key,Bytes& ct,Root& ss){
    PCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr,key.get(),nullptr),EVP_PKEY_CTX_free);size_t n=ct.size(),l=ss.size();
    need(bool(ctx)&&EVP_PKEY_encapsulate_init(ctx.get(),nullptr)==1&&EVP_PKEY_encapsulate(ctx.get(),ct.data(),&n,ss.data(),&l)==1&&n==CT&&l==ss.size(),"ML-KEM encapsulation");
}
#endif
PKey view_key(const View& v,uint64_t index){
    auto d=derive(v.root,"kem-seed",v.chain,v.suite,index);
    try{auto p=key_import(d,true);OPENSSL_cleanse(d.data(),d.size());return p;}catch(...){OPENSSL_cleanse(d.data(),d.size());throw;}
}
Bytes aad(const Seed& chain,const Seed& suite,const Coin& c,std::span<const uint8_t> kem){
    Bytes b{'F','i','r','o','P','Q','/','n','o','t','e','/','1',0};append(b,chain);append(b,suite);
    for(auto x:c.key)integer(b,x,2);for(auto x:c.commitment)integer(b,x,2);append(b,kem);return b;
}
Root aead_key(std::span<const uint8_t> ss,const Seed& chain,const Seed& suite){return derive32(ss,"note-aead",chain,suite,0);}
Bytes encrypt(const Root& key,std::span<const uint8_t> nonce,std::span<const uint8_t> ad,std::span<const uint8_t> plain){
    CCtx ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);int n=0,m=0;
    Bytes out(plain.size()+AUTH);
    need(bool(ctx)&&EVP_EncryptInit_ex(ctx.get(),EVP_aes_256_gcm(),nullptr,key.data(),nonce.data())==1&&
      EVP_EncryptUpdate(ctx.get(),nullptr,&n,ad.data(),int(ad.size()))==1&&
      EVP_EncryptUpdate(ctx.get(),out.data(),&n,plain.data(),int(plain.size()))==1&&
      EVP_EncryptFinal_ex(ctx.get(),out.data()+n,&m)==1&&size_t(n+m)==plain.size()&&
      EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_GET_TAG,AUTH,out.data()+plain.size())==1,"encrypt");
    return out;
}
std::optional<Bytes> decrypt(const Root& key,std::span<const uint8_t> nonce,std::span<const uint8_t> ad,std::span<const uint8_t> ct,size_t size=BODY){
    if(size>4096||ct.size()!=size+AUTH)return {};
    CCtx ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);Bytes p(size);int n=0,m=0;
    bool ok=bool(ctx)&&EVP_DecryptInit_ex(ctx.get(),EVP_aes_256_gcm(),nullptr,key.data(),nonce.data())==1&&
      EVP_DecryptUpdate(ctx.get(),nullptr,&n,ad.data(),int(ad.size()))==1&&
      EVP_DecryptUpdate(ctx.get(),p.data(),&n,ct.data(),int(size))==1&&
      EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_SET_TAG,AUTH,const_cast<uint8_t*>(ct.data()+size))==1&&
      EVP_DecryptFinal_ex(ctx.get(),p.data()+n,&m)==1&&size_t(n+m)==size;
    if(!ok){OPENSSL_cleanse(p.data(),p.size());return {};}return p;
}
Bytes opening_bytes(const Opening& o,size_t reserve=BODY){
    Bytes p;p.reserve(reserve);integer(p,o.amount,8);for(const auto& a:o.randomness)for(size_t i=0;i<bloom::D;i+=8){
        uint8_t x=0;for(unsigned j=0;j<8;++j){need(a[i+j]<=1,"nonbinary opening");x|=uint8_t(a[i+j]<<j);}p.push_back(x);}
    need(p.size()==BODY,"opening size");return p;
}
Opening opening(std::span<const uint8_t> p){
    need(p.size()==BODY,"note body");Opening o{read(p.first(8)),bloom::PolyVec(R)};size_t off=8;
    for(auto& a:o.randomness)for(size_t i=0;i<bloom::D;i+=8){auto b=p[off++];for(unsigned j=0;j<8;++j)a[i+j]=(b>>j)&1;}return o;
}
bool address_shape(const Address& a){return nonzero(a.chain)&&nonzero(a.suite)&&a.key.size()==KEY&&a.kem_key.size()==PK&&
  std::all_of(a.key.begin(),a.key.end(),[](auto x){return x<bloom::P;})&&std::any_of(a.key.begin(),a.key.end(),[](auto x){return x!=0;});}
Bytes checksum(std::span<const uint8_t> b){Bytes out(32);unsigned n=0;need(EVP_Digest(b.data(),b.size(),out.data(),&n,EVP_sha256(),nullptr)==1&&n==32,"hash");return out;}
std::optional<Received> receive(const Suite& s,const View& v,const Issued& address,const Coin& c){
    if(v.suite!=s.seed()||address.address.chain!=v.chain||address.address.suite!=v.suite||
      address.address.key!=c.key||!s.valid_coin(c)||c.note.size()!=NOTE||c.note[0]!=1)return {};
    try{
        auto sk=view_key(v,address.index);if(pub(sk)!=address.address.kem_key)return {};
        auto kem=std::span<const uint8_t>(c.note).subspan(1,CT);
        Root ss{};if(!decaps(sk,kem,ss))return {};
        auto key=aead_key(ss,v.chain,v.suite);OPENSSL_cleanse(ss.data(),ss.size());
        auto p=decrypt(key,std::span<const uint8_t>(c.note).subspan(1+CT,NONCE),aad(v.chain,v.suite,c,kem),std::span<const uint8_t>(c.note).subspan(1+CT+NONCE));
        OPENSSL_cleanse(key.data(),key.size());if(!p)return {};
        auto o=opening(*p);OPENSSL_cleanse(p->data(),p->size());
        if(s.commit(o)!=c.commitment)return {};
        return Received{address.index,c,std::move(o)};
    }catch(...){return {};}
}
}
namespace {
constexpr size_t CONTACT_SIZE=1+64+PK+32, REQUEST_SIZE=1+CT+NONCE+8+AUTH, REPLY_SIZE=1+NONCE+8+ADDRESS+AUTH;
PKey contact_key(const View& v){
    auto d=derive(v.root,"reusable-contact-kem",v.chain,v.suite,0);
    try{auto p=key_import(d,true);OPENSSL_cleanse(d.data(),d.size());return p;}catch(...){OPENSSL_cleanse(d.data(),d.size());throw;}
}
Bytes contact_ad(const Seed& chain,const Seed& suite,std::span<const uint8_t> kem){
    Bytes b{'F','i','r','o','P','Q','/','c','o','n','t','a','c','t','/','1'};
    append(b,chain);append(b,suite);append(b,kem);return b;
}
Bytes reply_ad(const Request& r){Bytes b{'F','i','r','o','P','Q','/','r','e','p','l','y','/','1'};append(b,r.chain);append(b,r.suite);append(b,checksum(r.wire));return b;}
}
Bytes encode_contact(const Contact& c){
    need(nonzero(c.chain)&&nonzero(c.suite)&&c.kem_key.size()==PK,"contact");Bytes b{1};append(b,c.chain);append(b,c.suite);append(b,c.kem_key);append(b,checksum(b));return b;
}
Contact decode_contact(const Bytes& b){
    need(b.size()==CONTACT_SIZE&&b[0]==1,"contact encoding");auto h=checksum(std::span<const uint8_t>(b).first(b.size()-32));
    need(CRYPTO_memcmp(h.data(),b.data()+b.size()-32,32)==0,"contact checksum");Contact c;
    std::copy_n(b.begin()+1,32,c.chain.begin());std::copy_n(b.begin()+33,32,c.suite.begin());c.kem_key.assign(b.begin()+65,b.end()-32);
    (void)key_import(c.kem_key,false);(void)encode_contact(c);return c;
}
Request request_invoice(const Contact& c,Amount amount){
    (void)encode_contact(c);need(amount>0&&amount<=MAX_AMOUNT,"amount");
    auto pk=key_import(c.kem_key,false);Bytes kem(CT);Root ss{};encaps(pk,kem,ss);
    auto key=derive32(ss,"request-key",c.chain,c.suite,0);auto reply=derive32(ss,"reply-key",c.chain,c.suite,0);OPENSSL_cleanse(ss.data(),ss.size());
    std::array<uint8_t,NONCE> nonce{};random(nonce);Bytes p;integer(p,amount,8);
    auto sealed=encrypt(key,nonce,contact_ad(c.chain,c.suite,kem),p);OPENSSL_cleanse(key.data(),key.size());
    Request r{{1},reply,amount,c.chain,c.suite};append(r.wire,kem);append(r.wire,nonce);append(r.wire,sealed);return r;
}
Contact Wallet::contact()const{auto k=contact_key(view());return {chain_,suite_.seed(),pub(k)};}
Bytes Wallet::issue_invoice(const Bytes& wire,uint64_t fresh_index)const{
    need(wire.size()==REQUEST_SIZE&&wire[0]==1,"request encoding");
    auto sk=contact_key(view());auto kem=std::span<const uint8_t>(wire).subspan(1,CT);
    Root ss{};need(decaps(sk,kem,ss),"request decapsulation");
    auto key=derive32(ss,"request-key",chain_,suite_.seed(),0);auto reply=derive32(ss,"reply-key",chain_,suite_.seed(),0);OPENSSL_cleanse(ss.data(),ss.size());
    auto p=decrypt(key,std::span<const uint8_t>(wire).subspan(1+CT,NONCE),contact_ad(chain_,suite_.seed(),kem),std::span<const uint8_t>(wire).subspan(1+CT+NONCE),8);
    OPENSSL_cleanse(key.data(),key.size());need(bool(p),"request authentication");auto amount=read(*p);need(amount>0&&amount<=MAX_AMOUNT,"request amount");
    Request r{wire,reply,amount,chain_,suite_.seed()};auto a=encode_address(address(fresh_index).address);append(*p,a);
    std::array<uint8_t,NONCE> nonce{};random(nonce);auto sealed=encrypt(reply,nonce,reply_ad(r),*p);OPENSSL_cleanse(reply.data(),reply.size());OPENSSL_cleanse(r.response_key.data(),r.response_key.size());
    Bytes out{1};append(out,nonce);append(out,sealed);return out;
}
Address accept_invoice(const Request& r,const Bytes& response){
    need(response.size()==REPLY_SIZE&&response[0]==1&&r.wire.size()==REQUEST_SIZE,"response encoding");
    auto p=decrypt(r.response_key,std::span<const uint8_t>(response).subspan(1,NONCE),reply_ad(r),std::span<const uint8_t>(response).subspan(1+NONCE),8+ADDRESS);
    need(p&&read(std::span<const uint8_t>(*p).first(8))==r.amount,"response authentication/amount");
    auto a=decode_address(Bytes(p->begin()+8,p->end()));need(a.chain==r.chain&&a.suite==r.suite,"response domain");return a;
}
Root new_root(){Root r{};random(r);return r;}
Bytes encode_address(const Address& a){
    need(address_shape(a),"address");Bytes b{1};append(b,a.chain);append(b,a.suite);
    for(auto c:a.key)integer(b,c,2);append(b,a.kem_key);auto h=checksum(b);append(b,h);return b;
}
Address decode_address(const Bytes& b){
    need(b.size()==ADDRESS&&b[0]==1,"address size/version");auto h=checksum(std::span<const uint8_t>(b).first(b.size()-32));
    need(CRYPTO_memcmp(h.data(),b.data()+b.size()-32,32)==0,"address checksum");
    Address a;std::copy_n(b.begin()+1,32,a.chain.begin());std::copy_n(b.begin()+33,32,a.suite.begin());
    for(size_t i=0;i<KEY;++i)a.key.push_back(uint16_t(read(std::span<const uint8_t>(b).subspan(65+2*i,2))));
    a.kem_key.assign(b.begin()+65+2*KEY,b.end()-32);need(address_shape(a),"address encoding");
    (void)key_import(a.kem_key,false);return a;
}
Wallet::Wallet(Root master,Seed chain,const Suite& suite):suite_(suite),chain_(chain){
    need(nonzero(master)&&nonzero(chain),"wallet seed");
    spending_=derive32(master,"spend-root",chain_,suite_.seed(),0);
    viewing_=derive32(master,"view-root",chain_,suite_.seed(),0);OPENSSL_cleanse(master.data(),master.size());
}
Wallet::~Wallet(){OPENSSL_cleanse(spending_.data(),spending_.size());OPENSSL_cleanse(viewing_.data(),viewing_.size());}
View Wallet::view()const{return {viewing_,chain_,suite_.seed()};}
Issued Wallet::address(uint64_t i)const{
    auto seed=derive32(spending_,"coin-key",chain_,suite_.seed(),i);
    auto dummy=derive32(spending_,"address-unused-blind",chain_,suite_.seed(),i);
    auto owned=suite_.coin(1,seed,dummy,Bytes{1});OPENSSL_cleanse(seed.data(),seed.size());OPENSSL_cleanse(dummy.data(),dummy.size());
    auto k=view_key(view(),i);return {i,{chain_,suite_.seed(),std::move(owned.coin.key),pub(k)}};
}
PaymentNote pay(const Suite& s,const Seed& chain,const Address& a,Amount amount){
    need(address_shape(a)&&a.chain==chain&&a.suite==s.seed(),"wrong address domain");
    auto rnd=new_root();auto o=s.blind(amount,rnd);OPENSSL_cleanse(rnd.data(),rnd.size());
    Coin c{a.key,s.commit(o),{}};auto pk=key_import(a.kem_key,false);
    Bytes kem(CT);Root ss{};encaps(pk,kem,ss);
    Root key=aead_key(ss,chain,s.seed());OPENSSL_cleanse(ss.data(),ss.size());std::array<uint8_t,NONCE> nonce{};random(nonce);
    auto p=opening_bytes(o);auto sealed=encrypt(key,nonce,aad(chain,s.seed(),c,kem),p);OPENSSL_cleanse(key.data(),key.size());OPENSSL_cleanse(p.data(),p.size());
    c.note={1};append(c.note,kem);append(c.note,nonce);append(c.note,sealed);need(s.valid_coin(c),"output");return {std::move(c),std::move(o)};
}
std::optional<Received> Wallet::scan(const Coin& c,uint64_t i)const{return receive(suite_,view(),address(i),c);}
Owned Wallet::recover(const Received& r)const{
    auto seed=derive32(spending_,"coin-key",chain_,suite_.seed(),r.index);
    auto dummy=derive32(spending_,"address-unused-blind",chain_,suite_.seed(),r.index);
    auto own=suite_.coin(1,seed,dummy,Bytes{1});OPENSSL_cleanse(seed.data(),seed.size());OPENSSL_cleanse(dummy.data(),dummy.size());
    auto checked=scan(r.coin,r.index);
    need(checked&&checked->opening.amount==r.opening.amount&&checked->opening.randomness==r.opening.randomness&&own.coin.key==r.coin.key,"invalid received opening");
    return {r.coin,r.opening,std::move(own.secret)};
}

namespace {
bool offline_shape(const OfflineAddress& a){return address_shape({a.chain,a.suite,a.master_public,a.kem_key});}
PKey offline_kem(const Root& view,const Seed& chain,const Seed& suite){
    auto seed=derive(view,"offline-kem-v2",chain,suite,0);
    try{auto k=key_import(seed,true);OPENSSL_cleanse(seed.data(),seed.size());return k;}
    catch(...){OPENSSL_cleanse(seed.data(),seed.size());throw;}
}
Bytes offline_ad(const Seed& chain,const Seed& suite,const Coin& c,std::span<const uint8_t> ct){
    auto b=aad(chain,suite,c,ct);b[12]='2'; // note domain version; AEAD key also domain separated
    return b;
}
struct OfflineDecoded {
    Opening opening;
    Seed mask;
    ~OfflineDecoded(){OPENSSL_cleanse(mask.data(),mask.size());}
};
std::optional<OfflineDecoded> receive_offline(const OfflineSuite& s,const OfflineView& v,const Coin& c){
    if(!offline_shape(v.address)||v.address.suite!=s.seed()||!s.values().valid_coin(c)||c.note.size()!=NOTE||c.note[0]!=2)return {};
    try{
        auto sk=offline_kem(v.root,v.address.chain,v.address.suite);if(pub(sk)!=v.address.kem_key)return {};
        auto ct=std::span<const uint8_t>(c.note).subspan(1,CT);Root ss{};if(!decaps(sk,ct,ss))return {};
        auto mask=derive32(ss,"offline-mask-v2",v.address.chain,s.seed(),0);
        auto key=derive32(ss,"offline-note-aead-v2",v.address.chain,s.seed(),0);OPENSSL_cleanse(ss.data(),ss.size());
        if(s.diversify(v.address.master_public,mask)!=c.key){OPENSSL_cleanse(key.data(),key.size());OPENSSL_cleanse(mask.data(),mask.size());return {};}
        auto p=decrypt(key,std::span<const uint8_t>(c.note).subspan(1+CT,NONCE),offline_ad(v.address.chain,s.seed(),c,ct),std::span<const uint8_t>(c.note).subspan(1+CT+NONCE));
        OPENSSL_cleanse(key.data(),key.size());if(!p){OPENSSL_cleanse(mask.data(),mask.size());return {};}
        auto o=opening(*p);OPENSSL_cleanse(p->data(),p->size());
        if(s.values().commit(o)!=c.commitment){OPENSSL_cleanse(mask.data(),mask.size());return {};}
        OfflineDecoded out{std::move(o),mask};OPENSSL_cleanse(mask.data(),mask.size());return out;
    }catch(...){return {};}
}
}
Bytes encode_offline_address(const OfflineAddress& a){
    need(offline_shape(a),"offline address");Bytes b{2};append(b,a.chain);append(b,a.suite);
    for(auto c:a.master_public)integer(b,c,2);append(b,a.kem_key);append(b,checksum(b));return b;
}
OfflineAddress decode_offline_address(const Bytes& b){
    need(b.size()==ADDRESS&&b[0]==2,"offline address version/size");
    auto h=checksum(std::span<const uint8_t>(b).first(b.size()-32));need(CRYPTO_memcmp(h.data(),b.data()+b.size()-32,32)==0,"offline address checksum");
    OfflineAddress a;std::copy_n(b.begin()+1,32,a.chain.begin());std::copy_n(b.begin()+33,32,a.suite.begin());
    for(size_t i=0;i<KEY;++i)a.master_public.push_back(uint16_t(read(std::span<const uint8_t>(b).subspan(65+2*i,2))));
    a.kem_key.assign(b.begin()+65+2*KEY,b.end()-32);need(offline_shape(a),"offline address encoding");(void)key_import(a.kem_key,false);return a;
}
OfflineWallet::OfflineWallet(Root master,Seed chain,const OfflineSuite& s):suite_(s),chain_(chain){
    need(nonzero(master)&&nonzero(chain),"offline root");
    spending_=derive32(master,"offline-spending-root-v2",chain_,suite_.seed(),0);
    viewing_=derive32(master,"offline-view-root-v2",chain_,suite_.seed(),0);OPENSSL_cleanse(master.data(),master.size());
}
OfflineWallet::~OfflineWallet(){OPENSSL_cleanse(spending_.data(),spending_.size());OPENSSL_cleanse(viewing_.data(),viewing_.size());}
OfflineAddress OfflineWallet::address()const{
    auto k=suite_.master(spending_);auto kem=offline_kem(viewing_,chain_,suite_.seed());
    OPENSSL_cleanse(k.sk.s.data(),k.sk.s.size());return {chain_,suite_.seed(),std::move(k.pk),pub(kem)};
}
OfflineView OfflineWallet::view()const{return {viewing_,address()};}
PaymentNote pay_offline(const OfflineSuite& s,const Seed& chain,const OfflineAddress& a,Amount amount){
    need(offline_shape(a)&&a.chain==chain&&a.suite==s.seed(),"offline payment domain");
    auto pk=key_import(a.kem_key,false);Bytes ct(CT);Root ss{};encaps(pk,ct,ss);
    auto mask=derive32(ss,"offline-mask-v2",chain,s.seed(),0);auto key=derive32(ss,"offline-note-aead-v2",chain,s.seed(),0);OPENSSL_cleanse(ss.data(),ss.size());
    auto rnd=new_root();auto o=s.values().blind(amount,rnd);OPENSSL_cleanse(rnd.data(),rnd.size());
    Coin c{s.diversify(a.master_public,mask),s.values().commit(o),{}};OPENSSL_cleanse(mask.data(),mask.size());
    std::array<uint8_t,NONCE> nonce{};random(nonce);auto p=opening_bytes(o);
    auto sealed=encrypt(key,nonce,offline_ad(chain,s.seed(),c,ct),p);OPENSSL_cleanse(key.data(),key.size());OPENSSL_cleanse(p.data(),p.size());
    c.note={2};append(c.note,ct);append(c.note,nonce);append(c.note,sealed);need(s.values().valid_coin(c),"offline coin");return {std::move(c),std::move(o)};
}
std::optional<PaymentNote> scan_offline(const OfflineSuite& s,const OfflineView& v,const Coin& c){
    auto r=receive_offline(s,v,c);if(!r)return {};return PaymentNote{c,std::move(r->opening)};
}
std::optional<Owned> OfflineWallet::recover(const Coin& c)const{
    auto v=view();auto r=receive_offline(suite_,v,c);OPENSSL_cleanse(v.root.data(),v.root.size());if(!r)return {};
    auto sk=recover_key(r->mask);
    need(suite_.public_key(sk)==c.key,"offline spending witness");return Owned{c,std::move(r->opening),std::move(sk)};
}

bloom::SecretKey OfflineWallet::recover_key(const Seed& mask)const{
    auto master=suite_.master(spending_);
    auto sk=suite_.spend_key(master.sk,mask);
    OPENSSL_cleanse(master.sk.s.data(),master.sk.s.size());
    return sk;
}

namespace {
constexpr size_t THRESHOLD_PLAIN=BODY+3*32;
constexpr size_t THRESHOLD_NOTE=1+CT+NONCE+THRESHOLD_PLAIN+AUTH;
constexpr size_t THRESHOLD_ADDRESS=4+ADDRESS+3*KEY*2+32;
constexpr std::array<uint8_t,4> THRESHOLD_MAGIC{'S','T','A',3};
static_assert(THRESHOLD_NOTE==1413);

bool valid_roles(const threshold::Policy& roles){
    for(size_t i=0;i<roles.size();++i){
        const auto& key=roles[i];
        if(key.size()!=KEY || std::any_of(key.begin(),key.end(),[](auto x){return x>=bloom::P;}) ||
           std::none_of(key.begin(),key.end(),[](auto x){return x!=0;})) return false;
        for(size_t j=0;j<i;++j) if(key==roles[j]) return false;
    }
    return true;
}

// Scope erasure covers failed KEM imports, AEAD checks and invalid public records.
struct TemporarySeed {
    Root bytes{};
    ~TemporarySeed(){OPENSSL_cleanse(bytes.data(),bytes.size());}
};
struct TemporaryPlain {
    Bytes bytes;
    ~TemporaryPlain(){if(!bytes.empty()) OPENSSL_cleanse(bytes.data(),bytes.size());}
};

Bytes threshold_ad(const ThresholdAddress& address,const threshold::FundedCoin& f,
                   std::span<const uint8_t> kem,std::string_view label="FiroPQ/threshold-receipt/v3"){
    Bytes ad(label.begin(),label.end());
    append(ad,checksum(encode_threshold_address(address)));
    for(auto x:f.coin.key) integer(ad,x,2);
    for(auto x:f.coin.commitment) integer(ad,x,2);
    for(const auto& role:f.roles) for(auto x:role) integer(ad,x,2);
    append(ad,kem);
    return ad;
}

struct ThresholdDecoded {
    ThresholdScanned scanned;
    Seed tracking_mask{};
    ~ThresholdDecoded(){
        OPENSSL_cleanse(tracking_mask.data(),tracking_mask.size());
        for(auto& m:scanned.masks) OPENSSL_cleanse(m.data(),m.size());
    }
};

std::optional<ThresholdDecoded> receive_threshold(const OfflineSuite& s,const OfflineView& view,
        const threshold::Policy& roster,const threshold::FundedCoin& f){
    if(view.address.suite!=s.seed() || !offline_shape(view.address) || !valid_roles(roster) ||
       !valid_roles(f.roles) || !s.values().valid_coin(f.coin) || f.coin.note.size()!=THRESHOLD_NOTE ||
       f.coin.note.front()!=3) return {};
    try {
        auto sk=offline_kem(view.root,view.address.chain,s.seed());
        if(pub(sk)!=view.address.kem_key) return {};
        const auto note=std::span<const uint8_t>(f.coin.note);
        const auto kem=note.subspan(1,CT);
        TemporarySeed ss,key;
        if(!decaps(sk,kem,ss.bytes)) return {};
        key.bytes=derive32(ss.bytes,"threshold-note-aead-v3",view.address.chain,s.seed(),0);
        auto clear=decrypt(key.bytes,note.subspan(1+CT,NONCE),threshold_ad({view.address,roster},f,kem),
                           note.subspan(1+CT+NONCE),THRESHOLD_PLAIN);
        if(!clear) return {};
        TemporaryPlain p{std::move(*clear)};
        ThresholdDecoded result{};
        result.tracking_mask=derive32(ss.bytes,"threshold-tracking-mask-v3",view.address.chain,s.seed(),0);
        if(s.diversify(view.address.master_public,result.tracking_mask)!=f.coin.key) return {};
        result.scanned.opening=opening(std::span<const uint8_t>(p.bytes).first(BODY));
        if(s.values().commit(result.scanned.opening)!=f.coin.commitment) return {};
        for(size_t i=0;i<roster.size();++i){
            auto& m=result.scanned.masks[i];
            std::copy_n(p.bytes.begin()+BODY+i*m.size(),m.size(),m.begin());
            if(s.diversify(roster[i],m)!=f.roles[i]) return {};
        }
        return result;
    }catch(const std::exception&){return {};}
}
} // namespace

Bytes encode_shielded_opening(const shielded::values::Opening& o) {
    need(o.asset<3 && o.amount>0,"invalid shielded note opening");
    Bytes out;out.reserve(shielded_plain_bytes);out.push_back(o.asset);
    integer(out,o.amount,8);append(out,o.blind);return out;
}
shielded::values::Opening decode_shielded_opening(const Bytes& data) {
    need(data.size()==shielded_plain_bytes && data[0]<3,"shielded opening framing");
    shielded::values::Opening o{};
    o.asset=data[0];o.amount=read(std::span<const uint8_t>(data).subspan(1,8));
    need(o.amount>0,"zero shielded note");
    std::copy_n(data.begin()+9,o.blind.size(),o.blind.begin());return o;
}
shielded::values::Opening fresh_shielded_opening(uint8_t asset,Amount amount) {
    need(asset<3 && amount>0,"shielded amount or asset");
    shielded::values::Opening o{asset,amount,{}};random(o.blind);return o;
}
namespace {
bloom::Poly shielded_commitment(const shielded::values::Opening& o) {
    const auto commitment=shielded::values::commit(o);
    bloom::Poly poly{};
    for(size_t c=0;c<bloom::D;++c)poly[c]=uint16_t(commitment[2*c])|(uint16_t(commitment[2*c+1])<<8);
    return poly;
}
void check_shielded_suite(const OfflineSuite& s,const ThresholdAddress& a) {
    need(a.tracking.suite==s.seed() && s.seed()==OfflineSuite::suite_id(shielded_wallet_domain(a.tracking.chain)),
         "shielded wallet domain");
    (void)encode_threshold_address(a);
}
constexpr std::string_view shielded_ad_label="SparkPQ/shielded/three-assets/envelope/v1";
}
threshold::FundedCoin shielded_pay(const OfflineSuite& s,const Seed& chain,const ThresholdAddress& a,
                                  const shielded::values::Opening& o) {
    check_shielded_suite(s,a);need(chain==a.tracking.chain,"shielded address chain");
    TemporaryPlain clear{encode_shielded_opening(o)};
    TemporarySeed ss,mask,key;
    Bytes kem(CT);auto pk=key_import(a.tracking.kem_key,false);
    encaps(pk,kem,ss.bytes);
    mask.bytes=derive32(ss.bytes,"shielded-note-owner-v1",chain,s.seed(),0);
    threshold::FundedCoin f;
    f.coin.key=s.diversify(a.tracking.master_public,mask.bytes);
    f.coin.commitment=shielded_commitment(o);
    for(size_t i=0;i<3;++i){
        mask.bytes=derive32(ss.bytes,"shielded-note-role-v1",chain,s.seed(),i);
        f.roles[i]=s.diversify(a.roster[i],mask.bytes);
    }
    key.bytes=derive32(ss.bytes,"shielded-note-aead-v1",chain,s.seed(),0);
    std::array<uint8_t,NONCE> nonce{};random(nonce);
    auto cipher=encrypt(key.bytes,nonce,threshold_ad(a,f,kem,shielded_ad_label),clear.bytes);
    f.coin.note=std::move(kem);append(f.coin.note,nonce);append(f.coin.note,cipher);
    (void)encode_shielded_note(f);
    return f;
}
ShieldedOwned::~ShieldedOwned() {
    if(!tracking.s.empty())OPENSSL_cleanse(tracking.s.data(),tracking.s.size());
    OPENSSL_cleanse(masks.data(),sizeof(masks));
    OPENSSL_cleanse(&opening,sizeof(opening));
}
std::optional<ShieldedOwned> shielded_recover(const OfflineSuite& s,const OfflineWallet& w,
        const threshold::Policy& roster,const threshold::FundedCoin& f) {
    try{
        (void)encode_shielded_note(f);
        auto view=w.view();
        TemporarySeed viewing{view.root};
        OPENSSL_cleanse(view.root.data(),view.root.size());
        const ThresholdAddress addr{view.address,roster};
        check_shielded_suite(s,addr);
        const auto& chain=view.address.chain;
        TemporarySeed ss,key,track;
        auto sk=offline_kem(viewing.bytes,chain,s.seed());
        const auto note=std::span<const uint8_t>(f.coin.note);
        const auto kem=note.first(CT);
        if(!decaps(sk,kem,ss.bytes))return {};
        key.bytes=derive32(ss.bytes,"shielded-note-aead-v1",chain,s.seed(),0);
        auto plain=decrypt(key.bytes,note.subspan(CT,NONCE),threshold_ad(addr,f,kem,shielded_ad_label),
                           note.subspan(CT+NONCE),shielded_plain_bytes);
        if(!plain)return {};
        TemporaryPlain clear{std::move(*plain)};
        ShieldedOwned result{};
        result.opening=decode_shielded_opening(clear.bytes);
        if(shielded_commitment(result.opening)!=f.coin.commitment)return {};
        for(size_t i=0;i<3;++i){
            result.masks[i]=derive32(ss.bytes,"shielded-note-role-v1",chain,s.seed(),i);
            if(s.diversify(roster[i],result.masks[i])!=f.roles[i])return {};
        }
        track.bytes=derive32(ss.bytes,"shielded-note-owner-v1",chain,s.seed(),0);
        result.tracking=w.recover_key(track.bytes);
        if(s.public_key(result.tracking)!=f.coin.key)return {};
        return result;
    }catch(const std::exception&){return {};}
}

Bytes encode_threshold_address(const ThresholdAddress& a){
    need(offline_shape(a.tracking)&&valid_roles(a.roster),"invalid threshold address");
    need(std::none_of(a.roster.begin(),a.roster.end(),[&](const Coeffs& k){return k==a.tracking.master_public;}),
         "tracking key reused in roster");
    Bytes data(THRESHOLD_MAGIC.begin(),THRESHOLD_MAGIC.end());
    append(data,encode_offline_address(a.tracking));
    for(const auto& role:a.roster) for(auto x:role) integer(data,x,2);
    append(data,checksum(data));
    return data;
}

ThresholdAddress decode_threshold_address(const Bytes& data){
    need(data.size()==THRESHOLD_ADDRESS && std::equal(THRESHOLD_MAGIC.begin(),THRESHOLD_MAGIC.end(),data.begin()),
         "threshold address framing");
    auto digest=checksum(std::span<const uint8_t>(data).first(data.size()-32));
    need(CRYPTO_memcmp(digest.data(),data.data()+data.size()-32,32)==0,"threshold address checksum");
    ThresholdAddress a;
    auto at=data.begin()+THRESHOLD_MAGIC.size();
    a.tracking=decode_offline_address(Bytes(at,at+ADDRESS));
    at+=ADDRESS;
    for(auto& role:a.roster){
        role.resize(KEY);
        for(auto& x:role){x=uint16_t(at[0])|(uint16_t(at[1])<<8);at+=2;}
    }
    (void)encode_threshold_address(a);
    return a;
}

ThresholdPayment pay_threshold(const OfflineSuite& s,const Seed& chain,const ThresholdAddress& a,Amount amount){
    (void)encode_threshold_address(a);
    need(a.tracking.chain==chain && a.tracking.suite==s.seed(),"threshold address domain");
    need(amount>0 && amount<=MAX_AMOUNT,"threshold amount");
    TemporarySeed ss,tracking,key,rnd;
    Bytes kem(CT);
    auto pk=key_import(a.tracking.kem_key,false);
    encaps(pk,kem,ss.bytes);
    tracking.bytes=derive32(ss.bytes,"threshold-tracking-mask-v3",chain,s.seed(),0);
    key.bytes=derive32(ss.bytes,"threshold-note-aead-v3",chain,s.seed(),0);
    random(rnd.bytes);
    ThresholdPayment payment;
    payment.opening=s.values().blind(amount,rnd.bytes);
    auto& f=payment.funded;
    f.coin.key=s.diversify(a.tracking.master_public,tracking.bytes);
    f.coin.commitment=s.values().commit(payment.opening);
    TemporaryPlain plain{opening_bytes(payment.opening,THRESHOLD_PLAIN)};
    TemporarySeed mask;
    for(size_t i=0;i<a.roster.size();++i){
        random(mask.bytes);
        f.roles[i]=s.diversify(a.roster[i],mask.bytes);
        append(plain.bytes,mask.bytes);
    }
    need(valid_roles(f.roles),"invalid funded policy keys");
    std::array<uint8_t,NONCE> nonce{};
    random(nonce);
    auto ciphertext=encrypt(key.bytes,nonce,threshold_ad(a,f,kem),plain.bytes);
    f.coin.note={3};append(f.coin.note,kem);append(f.coin.note,nonce);append(f.coin.note,ciphertext);
    need(f.coin.note.size()==THRESHOLD_NOTE && s.values().valid_coin(f.coin),"invalid funded note");
    return payment;
}

std::optional<ThresholdScanned> scan_threshold(const OfflineSuite& s,const OfflineView& view,
        const threshold::Policy& roster,const threshold::FundedCoin& f){
    auto received=receive_threshold(s,view,roster,f);
    if(!received) return {};
    return std::move(received->scanned);
}

std::optional<ThresholdOwned> recover_threshold(const OfflineSuite& s,const OfflineWallet& wallet,
        const threshold::Policy& roster,const threshold::FundedCoin& f){
    auto view=wallet.view();
    auto received=receive_threshold(s,view,roster,f);
    OPENSSL_cleanse(view.root.data(),view.root.size());
    if(!received) return {};
    auto secret=wallet.recover_key(received->tracking_mask);
    need(s.public_key(secret)==f.coin.key,"threshold tracking witness");
    return ThresholdOwned{{f.coin,std::move(received->scanned.opening),std::move(secret)},
                          received->scanned.masks};
}


MintPQ Wallet::mint(const LabPool& pool,const Seed& funding,Amount value,Amount fee,const std::vector<Recipient>& recipients)const{
    need(pool.chain()==chain_&&pool.suite_seed()==suite_.seed()&&pool.funding_available(funding),"wrong pool/funding");
    need(!recipients.empty()&&recipients.size()<=MAX_ITEMS&&value>fee&&value<=MAX_AMOUNT,"mint limits");
    Amount sum=fee;MintPQ t{funding,fee,{},{}};std::vector<Opening> openings;std::set<Coeffs> keys;
    for(const auto& r:recipients){
        need(r.amount>0&&r.amount<=value-sum&&keys.insert(r.address.key).second,"mint value/duplicate key");
        need(std::none_of(pool.ring().begin(),pool.ring().end(),[&](const Coin& c){return c.key==r.address.key;}),"already used invoice");
        sum+=r.amount;auto note=pay(suite_,chain_,r.address,r.amount);t.coins.push_back(std::move(note.coin));openings.push_back(std::move(note.opening));
    }
    need(sum==value,"mint balance");auto rng=new_root();
    t.value_proof=suite_.prove_values({},t.coins,value,fee,openings,pool.message(t),rng);OPENSSL_cleanse(rng.data(),rng.size());return t;
}
SpendPQ Wallet::spend(const LabPool& pool,const std::vector<Received>& received,const std::vector<Recipient>& recipients,
                     const std::vector<Payment>& exits,Amount fee,std::size_t start,std::size_t count)const{
    need(pool.chain()==chain_&&pool.suite_seed()==suite_.seed(),"wrong pool");
    need(!received.empty()&&received.size()<=MAX_ITEMS&&recipients.size()<=MAX_ITEMS&&exits.size()<=MAX_ITEMS&&
         (!recipients.empty()||!exits.empty())&&fee<=MAX_AMOUNT,"spend limits");
    SpendPQ t;t.anchor=pool.tip();t.fee=fee;t.cover_start=start;t.cover_count=count;t.exits=exits;
    auto ring=pool.cover(t);std::vector<SpendWitness> witnesses;std::vector<Opening> openings;
    std::vector<bloom::Poly> refreshed;std::set<Coeffs> tags,keys;Amount input_total=0,output_total=fee;
    for(const auto& r:received){
        auto own=recover(r);
        need(own.opening.amount<=MAX_AMOUNT-input_total,"input total overflow");input_total+=own.opening.amount;
        auto it=std::find_if(ring.begin(),ring.end(),[&](const Coin& c){return c.key==own.coin.key&&c.commitment==own.coin.commitment&&c.note==own.coin.note;});
        need(it!=ring.end(),"coin outside cover");auto tag=suite_.tag(own.secret);
        need(!pool.spent(tag)&&tags.insert(tag).second,"already spent");
        auto rng=new_root();auto o=suite_.blind(own.opening.amount,rng);OPENSSL_cleanse(rng.data(),rng.size());
        auto D=suite_.commit(o);refreshed.push_back(D);openings.push_back(o);t.inputs.push_back({tag,D,{}});
        witnesses.push_back({std::size_t(it-ring.begin()),std::move(own),std::move(o)});
    }
    for(const auto& e:exits){need(e.amount>0&&e.amount<=MAX_AMOUNT-output_total&&!e.script.empty()&&e.script.size()<=1024,"exit");output_total+=e.amount;}
    for(const auto& r:recipients){
        need(r.amount>0&&r.amount<=MAX_AMOUNT-output_total&&keys.insert(r.address.key).second,"output value/duplicate key");
        need(std::none_of(pool.ring().begin(),pool.ring().end(),[&](const Coin& c){return c.key==r.address.key;}),"already used invoice");
        output_total+=r.amount;auto note=pay(suite_,chain_,r.address,r.amount);t.coins.push_back(std::move(note.coin));openings.push_back(std::move(note.opening));
    }
    need(input_total==output_total,"spend balance");const auto msg=pool.message(t);
    for(std::size_t i=0;i<witnesses.size();++i){auto rng=new_root();t.inputs[i].proof=suite_.sign_member(ring,witnesses[i],t.inputs[i],msg,rng);OPENSSL_cleanse(rng.data(),rng.size());}
    Amount public_out=fee;for(const auto& e:exits)public_out+=e.amount;
    auto rng=new_root();t.value_proof=suite_.prove_values(refreshed,t.coins,0,public_out,openings,msg,rng);OPENSSL_cleanse(rng.data(),rng.size());return t;
}
std::vector<Received> scan_view(const Suite& s,const View& v,const std::vector<Issued>& book,const std::vector<Coin>& coins){
    need(book.size()<=65536&&coins.size()<=65536&&v.suite==s.seed(),"scan bound");
    std::map<Coeffs,const Issued*> index;for(const auto& a:book)need(index.emplace(a.address.key,&a).second,"duplicate issued key");
    std::vector<Received> out;for(const auto& c:coins){auto i=index.find(c.key);if(i!=index.end())if(auto r=receive(s,v,*i->second,c))out.push_back(std::move(*r));}return out;
}
}
