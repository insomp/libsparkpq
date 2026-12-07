#include <sparkpq/stern.hpp>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <numeric>
#include <set>
#include <stdexcept>
#include <string_view>

namespace sparkpq::stern {
namespace {
constexpr std::size_t ROUNDS=256, H=48, MAX_DIM=64, MAX_RING=64;
void append(Bytes& dst, ByteView src){dst.insert(dst.end(),src.begin(),src.end());}
void u32(Bytes& dst,std::uint32_t x){for(unsigned i=0;i<4;++i)dst.push_back(static_cast<Byte>(x>>(8*i)));}
Bytes encode(const Row& r){Bytes out;out.reserve(4*r.size());for(auto x:r)u32(out,x);return out;}
Row decode(ByteView b){if(b.size()%4)throw std::invalid_argument("residue width");Row out;for(std::size_t i=0;i<b.size();i+=4){std::uint32_t x=0;for(unsigned j=0;j<4;++j)x|=std::uint32_t(b[i+j])<<(8*j);out.push_back(x);}return out;}
bool eq(ByteView a,ByteView b){return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());}
bool residues(const Row& r,std::uint32_t q){return std::all_of(r.begin(),r.end(),[q](auto x){return x<q;});}
Bytes hash(std::string_view domain,std::initializer_list<ByteView> parts,std::size_t size=H){
    const std::string_view prefix="FiroPQ/independent-Stern-cpp/v1/";
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    if(!ctx||EVP_DigestInit_ex(ctx.get(),EVP_shake256(),nullptr)!=1)throw std::runtime_error("SHAKE init");
    auto add=[&](const void* p,std::size_t n){if(n&&EVP_DigestUpdate(ctx.get(),p,n)!=1)throw std::runtime_error("SHAKE update");};
    add(prefix.data(),prefix.size());add(domain.data(),domain.size());
    for(auto part:parts){Bytes len;u32(len,static_cast<std::uint32_t>(part.size()));add(len.data(),len.size());add(part.data(),part.size());}
    Bytes out(size);if(EVP_DigestFinalXOF(ctx.get(),out.data(),out.size())!=1)throw std::runtime_error("SHAKE output");return out;
}
Bytes random_bytes(std::size_t n){Bytes out(n);if(RAND_bytes(out.data(),static_cast<int>(n))!=1)throw std::runtime_error("RNG failed");return out;}
std::uint32_t below(std::uint32_t q){const std::uint64_t limit=(std::uint64_t{1}<<32)/q*q;for(;;){auto x=decode(random_bytes(4))[0];if(x<limit)return x%q;}}
Row mul(const Matrix& m,const Row& x,std::uint32_t q){Row out;for(const auto& row:m){std::uint64_t acc=0;for(std::size_t i=0;i<x.size();++i)acc=(acc+std::uint64_t(row[i])*x[i])%q;out.push_back(static_cast<std::uint32_t>(acc));}return out;}
Row perm(const Row& x,const Row& p){Row out;out.reserve(x.size());for(auto j:p)out.push_back(x[j]);return out;}
Row add(const Row& a,const Row& b,std::uint32_t q){Row c;for(std::size_t i=0;i<a.size();++i)c.push_back(static_cast<std::uint32_t>((std::uint64_t(a[i])+b[i])%q));return c;}
Row sub(const Row& a,const Row& b,std::uint32_t q){Row c;for(std::size_t i=0;i<a.size();++i)c.push_back(static_cast<std::uint32_t>((std::uint64_t(a[i])+q-b[i])%q));return c;}
bool binary(ByteView s,std::size_t n){return s.size()==n&&std::all_of(s.begin(),s.end(),[](auto x){return x<=1;});}
bool permutation(Row p){std::sort(p.begin(),p.end());for(std::size_t i=0;i<p.size();++i)if(p[i]!=i)return false;return true;}
Bytes commit(unsigned i,ByteView salt,ByteView a,ByteView b={}){const Byte type=static_cast<Byte>(i);return hash("commit",{ByteView(&type,1),salt,a,b});}
Bytes challenges(ByteView st,ByteView cs){Bytes out;for(std::uint32_t counter=0;out.size()<ROUNDS;++counter){auto b=hash("challenge",{st,cs,encode({counter})},512);for(auto x:b)if(x<255&&out.size()<ROUNDS)out.push_back(x%3);}return out;}
std::size_t proof_size(std::size_t d){return ROUNDS*(5*H+16*d);}
struct Opening{Row pi,r,t;std::array<Bytes,3> salt;};
}
Backend::Backend(std::uint32_t q,Matrix a,Matrix b):q_(q),a_(std::move(a)),b_(std::move(b)){
    if(q<=MAX_RING||q>=0x80000000U||a_.empty()||b_.empty()||a_.size()>MAX_DIM||b_.size()>MAX_DIM||a_[0].empty()||a_[0].size()>MAX_DIM)throw std::invalid_argument("toy dimensions");
    const auto n=a_[0].size();Bytes matrices;
    for(const auto* m:{&a_,&b_})for(const auto& row:*m){if(row.size()!=n||!residues(row,q))throw std::invalid_argument("matrix shape");append(matrices,encode(row));}
    auto h=hash("profile",{encode({q,static_cast<std::uint32_t>(n),static_cast<std::uint32_t>(a_.size()),static_cast<std::uint32_t>(b_.size()),static_cast<std::uint32_t>(ROUNDS),static_cast<std::uint32_t>(MAX_RING)}),matrices},32);
    std::copy(h.begin(),h.end(),profile_.parameter_id.begin());profile_.key_bytes=static_cast<std::uint32_t>(4*a_.size());profile_.tag_bytes=static_cast<std::uint32_t>(4*b_.size());profile_.witness_bytes=static_cast<std::uint32_t>(n);profile_.max_ring_members=MAX_RING;profile_.max_message_bytes=4096;profile_.max_proof_bytes=static_cast<std::uint32_t>(proof_size(n+MAX_RING));
}
bool Backend::supports(const Profile& p)const{return p.parameter_id==profile_.parameter_id&&p.key_bytes==profile_.key_bytes&&p.tag_bytes==profile_.tag_bytes&&p.witness_bytes==profile_.witness_bytes&&p.max_ring_members==profile_.max_ring_members&&p.max_message_bytes==profile_.max_message_bytes&&p.max_proof_bytes==profile_.max_proof_bytes;}
bool Backend::valid_key(const Profile& p,ByteView k)const{return supports(p)&&k.size()==p.key_bytes&&residues(decode(k),q_)&&std::any_of(k.begin(),k.end(),[](Byte x){return x!=0;});}
bool Backend::valid_tag(const Profile& p,ByteView t)const{return supports(p)&&t.size()==p.tag_bytes&&residues(decode(t),q_);}
Bytes Backend::public_key(ByteView s)const{if(!binary(s,profile_.witness_bytes))throw std::invalid_argument("binary witness");return encode(mul(a_,Row(s.begin(),s.end()),q_));}
Bytes Backend::generate_secret()const{for(unsigned i=0;i<128;++i){auto s=random_bytes(profile_.witness_bytes);for(auto& x:s)x&=1;if(valid_key(profile_,public_key(s)))return s;}throw std::runtime_error("no nonzero key");}
Bytes Backend::derive_tag(const Profile& p,ByteView s)const{if(!supports(p)||!binary(s,p.witness_bytes))throw std::invalid_argument("profile/witness");return encode(mul(b_,Row(s.begin(),s.end()),q_));}
Backend::Relation Backend::relation(const Statement& st)const{
    if(!supports(st.profile)||!valid_statement_shape(st)||!valid_tag(st.profile,st.tag))throw std::invalid_argument("statement");
    const auto n=std::size_t(profile_.witness_bytes),k=st.ring.count(profile_),d=n+k;std::set<Bytes> seen;std::vector<Row> keys;
    for(std::size_t i=0;i<k;++i){auto key=st.ring.at(profile_,i);if(!valid_key(profile_,key)||!seen.emplace(key.begin(),key.end()).second)throw std::invalid_argument("ring keys");keys.push_back(decode(key));}
    Relation rel{{},{}, {},d};
    for(std::size_t j=0;j<a_.size();++j){auto row=a_[j];for(const auto& key:keys)row.push_back((q_-key[j])%q_);row.resize(2*d);rel.m.push_back(std::move(row));rel.y.push_back(0);}
    for(auto row:b_){row.resize(2*d);rel.m.push_back(std::move(row));}auto tag=decode(st.tag);rel.y.insert(rel.y.end(),tag.begin(),tag.end());
    Row selector(2*d);std::fill(selector.begin()+static_cast<std::ptrdiff_t>(n),selector.begin()+static_cast<std::ptrdiff_t>(d),1);rel.m.push_back(std::move(selector));rel.y.push_back(1);
    Bytes framed;write_research_statement(st,[&](ByteView v){append(framed,v);});rel.statement=hash("statement",{framed});return rel;
}
Bytes Backend::prove(const Statement& st,std::size_t index,ByteView secret)const{
    const auto rel=relation(st);const auto d=rel.d,w=2*d;
    if(index>=st.ring.count(profile_)||!eq(public_key(secret),st.ring.at(profile_,index))||!eq(derive_tag(profile_,secret),st.tag))throw std::invalid_argument("not member");
    Row x(w);std::copy(secret.begin(),secret.end(),x.begin());x[secret.size()+index]=1;for(std::size_t i=0;i<d;++i)x[d+i]=1-x[i];if(mul(rel.m,x,q_)!=rel.y)throw std::logic_error("relation mismatch");
    Bytes cs;std::vector<Opening> op;op.reserve(ROUNDS);
    for(std::size_t i=0;i<ROUNDS;++i){Opening o; o.pi.resize(w);std::iota(o.pi.begin(),o.pi.end(),0U);for(std::size_t j=w;j>1;--j)std::swap(o.pi[j-1],o.pi[below(static_cast<std::uint32_t>(j))]);o.r.resize(w);for(auto& z:o.r)z=below(q_);o.t=add(o.r,x,q_);for(auto& salt:o.salt)salt=random_bytes(H);append(cs,commit(0,o.salt[0],encode(o.pi),encode(mul(rel.m,o.r,q_))));append(cs,commit(1,o.salt[1],encode(perm(o.r,o.pi))));append(cs,commit(2,o.salt[2],encode(perm(o.t,o.pi))));op.push_back(std::move(o));}
    const auto ch=challenges(rel.statement,cs);Bytes proof=cs;proof.reserve(proof_size(d));
    for(std::size_t i=0;i<ROUNDS;++i){const auto& o=op[i];if(ch[i]<2){append(proof,o.salt[0]);append(proof,o.salt[ch[i]+1]);append(proof,encode(o.pi));append(proof,encode(ch[i]==0?o.r:o.t));}else{append(proof,o.salt[1]);append(proof,o.salt[2]);append(proof,encode(perm(o.r,o.pi)));append(proof,encode(perm(x,o.pi)));}}
    return proof;
}
bool Backend::verify(const Statement& st,ByteView proof)const{
    try{const auto rel=relation(st);const auto d=rel.d,w=2*d;if(proof.size()!=proof_size(d))return false;const auto cs=proof.first(ROUNDS*3*H);const auto ch=challenges(rel.statement,cs);std::size_t off=cs.size();auto take=[&](std::size_t n){auto out=proof.subspan(off,n);off+=n;return out;};
    for(std::size_t i=0;i<ROUNDS;++i){auto c=[&](std::size_t j){return cs.subspan((3*i+j)*H,H);};auto s=take(H),t=take(H);auto a=decode(take(4*w)),b=decode(take(4*w));if(ch[i]<2){if(!permutation(a)||!residues(b,q_))return false;auto z=mul(rel.m,b,q_);if(ch[i]==1)z=sub(z,rel.y,q_);if(!eq(c(0),commit(0,s,encode(a),encode(z)))||!eq(c(ch[i]+1),commit(ch[i]+1,t,encode(perm(b,a)))))return false;}else{if(!residues(a,q_)||!residues(b,2)||std::accumulate(b.begin(),b.end(),std::uint32_t{0})!=d)return false;if(!eq(c(1),commit(1,s,encode(a)))||!eq(c(2),commit(2,t,encode(add(a,b,q_)))))return false;}}
    return off==proof.size();}catch(...){return false;}
}
} // namespace sparkpq::stern
