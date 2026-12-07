#include "wallet.hpp"
#include <openssl/evp.h>
#include <openssl/core_names.h>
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
using PKey=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
using PCtx=std::unique_ptr<EVP_PKEY_CTX,decltype(&EVP_PKEY_CTX_free)>;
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
PKey key_import(std::span<const uint8_t> material,bool secret){
    PCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr,"ML-KEM-768",nullptr),EVP_PKEY_CTX_free);
    need(bool(ctx)&&EVP_PKEY_fromdata_init(ctx.get())==1,"ML-KEM unavailable");
    OSSL_PARAM args[]={OSSL_PARAM_construct_octet_string(secret?OSSL_PKEY_PARAM_ML_KEM_SEED:OSSL_PKEY_PARAM_PUB_KEY,const_cast<uint8_t*>(material.data()),material.size()),OSSL_PARAM_construct_end()};
    EVP_PKEY* p=nullptr;need(EVP_PKEY_fromdata(ctx.get(),&p,secret?EVP_PKEY_KEYPAIR:EVP_PKEY_PUBLIC_KEY,args)==1&&p,"ML-KEM import");
    return PKey(p,EVP_PKEY_free);
}
Bytes pub(const PKey& k){Bytes a(PK);size_t n=a.size();need(EVP_PKEY_get_raw_public_key(k.get(),a.data(),&n)==1&&n==PK,"ML-KEM public export");return a;}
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
    need(bool(ctx)&&EVP_EncryptInit_ex2(ctx.get(),EVP_aes_256_gcm(),key.data(),nonce.data(),nullptr)==1&&
      EVP_EncryptUpdate(ctx.get(),nullptr,&n,ad.data(),int(ad.size()))==1&&
      EVP_EncryptUpdate(ctx.get(),out.data(),&n,plain.data(),int(plain.size()))==1&&
      EVP_EncryptFinal_ex(ctx.get(),out.data()+n,&m)==1&&size_t(n+m)==plain.size()&&
      EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_GET_TAG,AUTH,out.data()+plain.size())==1,"encrypt");
    return out;
}
std::optional<Bytes> decrypt(const Root& key,std::span<const uint8_t> nonce,std::span<const uint8_t> ad,std::span<const uint8_t> ct){
    if(ct.size()!=BODY+AUTH&&ct.size()!=BODY+32+AUTH)return {};
    const auto length=ct.size()-AUTH;
    CCtx ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);Bytes p(length);int n=0,m=0;
    bool ok=bool(ctx)&&EVP_DecryptInit_ex2(ctx.get(),EVP_aes_256_gcm(),key.data(),nonce.data(),nullptr)==1&&
      EVP_DecryptUpdate(ctx.get(),nullptr,&n,ad.data(),int(ad.size()))==1&&
      EVP_DecryptUpdate(ctx.get(),p.data(),&n,ct.data(),int(length))==1&&
      EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_SET_TAG,AUTH,const_cast<uint8_t*>(ct.data()+length))==1&&
      EVP_DecryptFinal_ex(ctx.get(),p.data()+n,&m)==1&&size_t(n+m)==length;
    if(!ok){OPENSSL_cleanse(p.data(),p.size());return {};}return p;
}
Bytes opening_bytes(const Opening& o){
    Bytes p;integer(p,o.amount,8);for(const auto& a:o.randomness)for(size_t i=0;i<bloom::D;i+=8){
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
      address.address.reusable!=s.offline_experiment()||
      (!address.address.reusable&&address.address.key!=c.key)||!s.valid_coin(c)||
      c.note.size()!=NOTE+(address.address.reusable?32:0)||c.note[0]!=(address.address.reusable?2:1))return {};
    try{
        auto sk=view_key(v,address.index);if(pub(sk)!=address.address.kem_key)return {};
        auto kem=std::span<const uint8_t>(c.note).subspan(1,CT);
        PCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr,sk.get(),nullptr),EVP_PKEY_CTX_free);
        Root ss{};size_t n=ss.size();
        if(!ctx||EVP_PKEY_decapsulate_init(ctx.get(),nullptr)!=1||EVP_PKEY_decapsulate(ctx.get(),ss.data(),&n,kem.data(),kem.size())!=1||n!=ss.size())return {};
        auto key=aead_key(ss,v.chain,v.suite);OPENSSL_cleanse(ss.data(),ss.size());
        auto p=decrypt(key,std::span<const uint8_t>(c.note).subspan(1+CT,NONCE),aad(v.chain,v.suite,c,kem),std::span<const uint8_t>(c.note).subspan(1+CT+NONCE));
        OPENSSL_cleanse(key.data(),key.size());if(!p)return {};
        auto o=opening(std::span<const uint8_t>(*p).first(BODY));Seed mask{};
        if(address.address.reusable)std::copy_n(p->begin()+BODY,32,mask.begin());
        OPENSSL_cleanse(p->data(),p->size());
        if(s.commit(o)!=c.commitment)return {};
        if(address.address.reusable&&s.masked_key(address.address.key,mask)!=c.key)return {};
        return Received{address.index,c,std::move(o),mask};
    }catch(...){return {};}
}
}
Root new_root(){Root r{};random(r);return r;}
Bytes encode_address(const Address& a){
    need(address_shape(a),"address");Bytes b{uint8_t(a.reusable?2:1)};append(b,a.chain);append(b,a.suite);
    for(auto c:a.key)integer(b,c,2);append(b,a.kem_key);auto h=checksum(b);append(b,h);return b;
}
Address decode_address(const Bytes& b){
    need(b.size()==ADDRESS&&(b[0]==1||b[0]==2),"address size/version");auto h=checksum(std::span<const uint8_t>(b).first(b.size()-32));
    need(CRYPTO_memcmp(h.data(),b.data()+b.size()-32,32)==0,"address checksum");
    Address a;a.reusable=b[0]==2;std::copy_n(b.begin()+1,32,a.chain.begin());std::copy_n(b.begin()+33,32,a.suite.begin());
    for(size_t i=0;i<KEY;++i)a.key.push_back(uint16_t(read(std::span<const uint8_t>(b).subspan(65+2*i,2))));
    a.kem_key.assign(b.begin()+65+2*KEY,b.end()-32);need(address_shape(a),"address encoding");
    (void)key_import(a.kem_key,false);return a;
}
Wallet::Wallet(Root master,Seed chain,const Suite& suite):suite_(suite),chain_(chain){
    need(nonzero(master)&&nonzero(chain),"wallet seed");
    spending_=derive32(master,"spend-root",chain_,suite_.seed(),0);
    viewing_=derive32(master,"view-root",chain_,suite_.seed(),0);OPENSSL_cleanse(master.data(),master.size());
}
View Wallet::view()const{return {viewing_,chain_,suite_.seed()};}
Issued Wallet::address(uint64_t i)const{
    auto seed=derive32(spending_,"coin-key",chain_,suite_.seed(),i);
    Coeffs key;
    if(suite_.offline_experiment())key=suite_.public_key(suite_.offline_recipient(seed));
    else{
        auto dummy=derive32(spending_,"address-unused-blind",chain_,suite_.seed(),i);
        key=suite_.coin(1,seed,dummy,Bytes{1}).coin.key;OPENSSL_cleanse(dummy.data(),dummy.size());
    }
    OPENSSL_cleanse(seed.data(),seed.size());
    auto k=view_key(view(),i);return {i,{chain_,suite_.seed(),std::move(key),pub(k),suite_.offline_experiment()}};
}
PaymentNote pay(const Suite& s,const Seed& chain,const Address& a,Amount amount){
    need(address_shape(a)&&a.chain==chain&&a.suite==s.seed()&&a.reusable==s.offline_experiment(),"wrong address domain");
    auto rnd=new_root();auto o=s.blind(amount,rnd);OPENSSL_cleanse(rnd.data(),rnd.size());
    Seed mask{};Coeffs output_key=a.key;
    if(a.reusable){mask=new_root();output_key=s.masked_key(a.key,mask);}
    Coin c{std::move(output_key),s.commit(o),{}};auto pk=key_import(a.kem_key,false);
    PCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr,pk.get(),nullptr),EVP_PKEY_CTX_free);
    Bytes kem(CT);Root ss{};size_t n=kem.size(),l=ss.size();
    need(bool(ctx)&&EVP_PKEY_encapsulate_init(ctx.get(),nullptr)==1&&EVP_PKEY_encapsulate(ctx.get(),kem.data(),&n,ss.data(),&l)==1&&n==CT&&l==ss.size(),"encapsulate");
    Root key=aead_key(ss,chain,s.seed());OPENSSL_cleanse(ss.data(),ss.size());std::array<uint8_t,NONCE> nonce{};random(nonce);
    auto p=opening_bytes(o);if(a.reusable)append(p,mask);OPENSSL_cleanse(mask.data(),mask.size());
    auto sealed=encrypt(key,nonce,aad(chain,s.seed(),c,kem),p);OPENSSL_cleanse(key.data(),key.size());OPENSSL_cleanse(p.data(),p.size());
    c.note={uint8_t(a.reusable?2:1)};append(c.note,kem);append(c.note,nonce);append(c.note,sealed);need(s.valid_coin(c),"output");return {std::move(c),std::move(o)};
}
std::optional<Received> Wallet::scan(const Coin& c,uint64_t i)const{return receive(suite_,view(),address(i),c);}
Owned Wallet::recover(const Received& r)const{
    auto checked=scan(r.coin,r.index);
    need(checked&&checked->opening.amount==r.opening.amount&&checked->opening.randomness==r.opening.randomness&&checked->mask==r.mask,"invalid received opening");
    auto seed=derive32(spending_,"coin-key",chain_,suite_.seed(),r.index);
    bloom::SecretKey secret;
    if(suite_.offline_experiment())secret=suite_.offline_recover(seed,checked->mask);
    else{
        auto dummy=derive32(spending_,"address-unused-blind",chain_,suite_.seed(),r.index);
        secret=suite_.coin(1,seed,dummy,Bytes{1}).secret;OPENSSL_cleanse(dummy.data(),dummy.size());
    }
    OPENSSL_cleanse(seed.data(),seed.size());
    need(suite_.public_key(secret)==r.coin.key,"invalid recovered key");
    return {r.coin,r.opening,std::move(secret)};
}
MintPQ Wallet::mint(const LabPool& pool,const Seed& funding,Amount value,Amount fee,const std::vector<Recipient>& recipients)const{
    need(pool.chain()==chain_&&pool.suite_seed()==suite_.seed()&&pool.funding_available(funding),"wrong pool/funding");
    need(!recipients.empty()&&recipients.size()<=MAX_ITEMS&&value>fee&&value<=MAX_AMOUNT,"mint limits");
    Amount sum=fee;MintPQ t{funding,fee,{},{}};std::vector<Opening> openings;std::set<Coeffs> keys;
    for(const auto& r:recipients){
        need(r.amount>0&&r.amount<=value-sum,"mint value");
        sum+=r.amount;auto note=pay(suite_,chain_,r.address,r.amount);
        need(keys.insert(note.coin.key).second&&std::none_of(pool.ring().begin(),pool.ring().end(),[&](const Coin& c){return c.key==note.coin.key;}),"already used output key");
        t.coins.push_back(std::move(note.coin));openings.push_back(std::move(note.opening));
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
        need(r.amount>0&&r.amount<=MAX_AMOUNT-output_total,"output value");
        output_total+=r.amount;auto note=pay(suite_,chain_,r.address,r.amount);
        need(keys.insert(note.coin.key).second&&std::none_of(pool.ring().begin(),pool.ring().end(),[&](const Coin& c){return c.key==note.coin.key;}),"already used output key");
        t.coins.push_back(std::move(note.coin));openings.push_back(std::move(note.opening));
    }
    need(input_total==output_total,"spend balance");const auto msg=pool.message(t);
    for(std::size_t i=0;i<witnesses.size();++i){auto rng=new_root();t.inputs[i].proof=suite_.sign_member(ring,witnesses[i],t.inputs[i],msg,rng);OPENSSL_cleanse(rng.data(),rng.size());}
    Amount public_out=fee;for(const auto& e:exits)public_out+=e.amount;
    auto rng=new_root();t.value_proof=suite_.prove_values(refreshed,t.coins,0,public_out,openings,msg,rng);OPENSSL_cleanse(rng.data(),rng.size());return t;
}
std::vector<Received> scan_view(const Suite& s,const View& v,const std::vector<Issued>& book,const std::vector<Coin>& coins){
    need(book.size()<=65536&&coins.size()<=65536&&v.suite==s.seed(),"scan bound");
    if(s.offline_experiment()){
        need(book.empty()||coins.size()<=65536/book.size(),"offline trial-decryption bound");
        std::vector<Received> out;for(const auto& c:coins)for(const auto& a:book)
            if(auto r=receive(s,v,a,c)){out.push_back(std::move(*r));break;}
        return out;
    }
    std::map<Coeffs,const Issued*> index;for(const auto& a:book)need(index.emplace(a.address.key,&a).second,"duplicate issued key");
    std::vector<Received> out;for(const auto& c:coins){auto i=index.find(c.key);if(i!=index.end())if(auto r=receive(s,v,*i->second,c))out.push_back(std::move(*r));}return out;
}
}
