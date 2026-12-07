#include "carrier.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <stdexcept>
#include <type_traits>
namespace sparkpq::native_bloom::carrier {
namespace {
constexpr size_t PROOF=65536, OFF_PROOF=800000, KEY=2*bloom::D, NOTE=4096;
size_t cap(uint8_t v){if(v==1)return MAX_PAYLOAD;if(v==2)return MAX_PAYLOAD_OFFLINE;throw std::invalid_argument("carrier version");}
void check(bool b,const char* s){if(!b)throw std::invalid_argument(s);}
bool nonzero(const Seed& s){return std::any_of(s.begin(),s.end(),[](auto b){return b!=0;});}
struct W{
 Bytes b;size_t limit=MAX_PAYLOAD, proof_limit=PROOF;
 void n(uint64_t x,unsigned len){for(unsigned i=0;i<len;++i)b.push_back(uint8_t(x>>(8*i)));}
 void raw(std::span<const uint8_t> s){check(b.size()<=limit&&s.size()<=limit-b.size(),"payload bound");b.insert(b.end(),s.begin(),s.end());}
 void field(const Bytes& a,size_t cap){check(a.size()<=cap,"field bound");n(a.size(),4);raw(a);}
 void coeff(const Coeffs& a){check(a.size()==KEY,"key width");for(auto c:a){check(c<bloom::P,"coefficient");n(c,2);}}
 void poly(const bloom::Poly& a){for(auto c:a){check(c<bloom::P,"polynomial");n(c,2);}}
 void coin(const Coin& c,bool note){coeff(c.key);poly(c.commitment);if(note)field(c.note,NOTE);}
 void coins(const std::vector<Coin>& c,bool notes,size_t cap){check(c.size()<=cap,"coin count");n(c.size(),2);for(auto& x:c)coin(x,notes);}
 void snapshot(const State& s){check(s.value<=MAX_AMOUNT&&s.tags.size()<=s.coins.size(),"state");n(s.value,8);coins(s.coins,false,MAX_COINS);n(s.tags.size(),2);for(auto& t:s.tags)coeff(t);}
 void op(const Operation& o,bool proof){std::visit([&](const auto& t){
 using T=std::decay_t<decltype(t)>;
 if constexpr(std::is_same_v<T,MintPQ>){n(1,1);raw(t.funding);n(t.fee,8);coins(t.coins,true,MAX_ITEMS);if(proof)field(t.value_proof,proof_limit);}
 else{n(2,1);raw(t.anchor);n(t.fee,8);check(t.cover_start<=MAX_COINS&&t.cover_count==64,"cover");n(t.cover_start,2);n(t.cover_count,2);
 check(t.inputs.size()==1&&t.exits.size()<=MAX_ITEMS,"input/exit count");n(t.inputs.size(),1);
 for(auto& i:t.inputs){coeff(i.tag);poly(i.refreshed);if(proof)field(i.proof,proof_limit);}
 coins(t.coins,true,MAX_ITEMS);n(t.exits.size(),1);
 for(auto& e:t.exits){n(e.amount,8);field(e.script,1024);}if(proof)field(t.value_proof,proof_limit);}
 },o);}
};
struct Rdr{
 const Bytes& b;size_t o{};size_t proof_limit=PROOF;
 std::span<const uint8_t> take(size_t n){check(n<=b.size()-o,"truncated");auto s=std::span<const uint8_t>(b).subspan(o,n);o+=n;return s;}
 uint64_t n(unsigned w){auto s=take(w);uint64_t x=0;for(unsigned i=0;i<w;++i)x|=uint64_t(s[i])<<(8*i);return x;}
 Seed seed(){Seed a{};auto s=take(a.size());std::copy(s.begin(),s.end(),a.begin());return a;}
 Bytes field(size_t cap){auto z=n(4);check(z<=cap,"field bound");auto a=take(size_t(z));return {a.begin(),a.end()};}
 Coeffs coeff(){Coeffs c(KEY);for(auto& x:c){x=uint16_t(n(2));check(x<bloom::P,"coefficient");}return c;}
 bloom::Poly poly(){bloom::Poly p{};for(auto& x:p){x=uint32_t(n(2));check(x<bloom::P,"polynomial");}return p;}
 std::vector<Coin> coins(bool notes,size_t cap){auto z=n(2);check(z<=cap,"coin count");std::vector<Coin> c;for(size_t i=0;i<z;++i)c.push_back({coeff(),poly(),notes?field(NOTE):Bytes{1}});return c;}
 State snapshot(){State s;s.value=n(8);s.coins=coins(false,MAX_COINS);auto z=n(2);check(s.value<=MAX_AMOUNT&&z<=s.coins.size(),"state");for(size_t i=0;i<z;++i)check(s.tags.insert(coeff()).second,"duplicate tag");return s;}
 Operation op(){auto type=n(1);if(type==1){MintPQ t;t.funding=seed();t.fee=n(8);t.coins=coins(true,MAX_ITEMS);t.value_proof=field(proof_limit);return t;}
 check(type==2,"type");SpendPQ t;t.anchor=seed();t.fee=n(8);t.cover_start=n(2);t.cover_count=n(2);
 check(t.cover_count==64&&t.cover_start<=MAX_COINS&&n(1)==1,"input count/cover");
 t.inputs.push_back({coeff(),poly(),field(proof_limit)});t.coins=coins(true,MAX_ITEMS);
 auto z=n(1);check(z<=MAX_ITEMS,"exit count");for(size_t i=0;i<z;++i)t.exits.push_back({n(8),field(1024)});t.value_proof=field(proof_limit);return t;}
};
Seed hash(const Bytes& b){Seed out{};bloom::Shake128(b).squeeze(out);return out;}
void add(Amount& a,Amount b){check(a<=MAX_AMOUNT&&b<=MAX_AMOUNT-a,"amount overflow");a+=b;}
void context(W& w,const Context& c){check(nonzero(c.chain)&&c.prevouts.size()>=1&&c.prevouts.size()<=16&&c.funding<=MAX_AMOUNT,"context");w.raw(c.chain);w.n(c.bootstrap,1);w.n(c.funding,8);w.n(c.prevouts.size(),1);std::set<Seed> ids;for(auto& id:c.prevouts){check(nonzero(id)&&ids.insert(id).second,"duplicate outpoint");w.raw(id);}}
}
Bytes encode(const Transition& t){W w;w.limit=cap(t.version);w.proof_limit=t.version==2?OFF_PROOF:PROOF;w.raw(Bytes{'P','Q','C',t.version});w.snapshot(t.before);w.op(t.op,true);check(w.b.size()<=w.limit,"payload size");return w.b;}
Transition decode(const Bytes& b){check(b.size()>=4&&b.size()<=MAX_PAYLOAD_OFFLINE,"payload size");Rdr r{b};auto m=r.take(4);check(m[0]=='P'&&m[1]=='Q'&&m[2]=='C'&&b.size()<=cap(m[3]),"payload version");r.proof_limit=m[3]==2?OFF_PROOF:PROOF;Transition t{r.snapshot(),r.op(),m[3]};check(r.o==b.size()&&encode(t)==b,"noncanonical payload");return t;}
Seed root(const Seed& chain,const State& s,uint8_t version){(void)cap(version);W w;w.raw(Bytes{'P','Q','S',version});w.raw(chain);w.snapshot(s);return hash(w.b);}
Seed setup_seed(const Seed& chain,uint8_t version){(void)cap(version);W w;w.raw(Bytes{'P','Q','A',version});w.raw(chain);return hash(w.b);}
Seed funding(const Context& c,uint8_t version){(void)cap(version);W w;w.raw(Bytes{'P','Q','F',uint8_t(version+1)});context(w,c);return hash(w.b);}
Bytes message(const Context& c,const Transition& t){W w;w.limit=cap(t.version);w.raw(Bytes{'P','Q','M',uint8_t(t.version+1)});context(w,c);w.raw(root(c.chain,t.before,t.version));w.op(t.op,false);return w.b;}
namespace {
template<class Member> State apply_impl(const Suite& suite,const Member& member,const Context& c,const Transition& t){
 (void)encode(t);auto msg=message(c,t);State out=t.before;std::set<Coeffs> keys;
 check(!c.bootstrap||(out.value==0&&out.coins.empty()&&out.tags.empty()),"bootstrap state");
 for(auto& coin:out.coins){auto pub=coin;pub.note={1};check(suite.valid_coin(pub)&&keys.insert(coin.key).second,"previous coin");coin.note={1};}
 if(t.version==2)for(auto& tag:out.tags)check(std::all_of(tag.begin(),tag.end(),[](auto x){return x<=3;}),"offline tag encoding");
 std::set<OfflineNonce> nonces;
 if constexpr(std::is_same_v<Member,OfflineSuite>)for(auto& coin:out.coins)check(nonces.insert(member.nonce(coin.key)).second,"nonce collision");
 auto append=[&](const std::vector<Coin>& cs){check(out.coins.size()+cs.size()<=MAX_COINS,"pool full");for(auto& coin:cs){check(suite.valid_coin(coin)&&keys.insert(coin.key).second,"duplicate/invalid coin");
 if constexpr(std::is_same_v<Member,OfflineSuite>)check(coin.note.size()==1317&&coin.note[0]==2&&nonces.insert(member.nonce(coin.key)).second,"offline note/nonce");
 out.coins.push_back({coin.key,coin.commitment,{1}});}};
 std::visit([&](const auto& tx){
 using T=std::decay_t<decltype(tx)>;
 if constexpr(std::is_same_v<T,MintPQ>){
 check(tx.funding==funding(c,t.version)&&c.funding>tx.fee&&!tx.coins.empty(),"mint funding");
 check(suite.verify_values({},tx.coins,c.funding,tx.fee,msg,tx.value_proof),"mint proof");
 add(out.value,c.funding-tx.fee);append(tx.coins);
 }else{
 check(!c.bootstrap&&c.funding==0&&tx.anchor==root(c.chain,t.before,t.version)&&tx.inputs.size()==1&&tx.cover_count==64&&tx.cover_start<=out.coins.size()&&tx.cover_count<=out.coins.size()-tx.cover_start,"spend context");
 check(!tx.coins.empty()||!tx.exits.empty(),"empty spend");Amount debit=tx.fee;
 for(auto& e:tx.exits){check(e.amount>0&&!e.script.empty(),"exit");add(debit,e.amount);}check(debit<=out.value,"insufficient pool");
 auto& in=tx.inputs.front();check(!out.tags.contains(in.tag),"spent tag");
 std::vector<Coin> ring(out.coins.begin()+tx.cover_start,out.coins.begin()+tx.cover_start+tx.cover_count);
 check(member.verify_member(ring,in,msg),"membership proof");check(suite.verify_values({in.refreshed},tx.coins,0,debit,msg,tx.value_proof),"balance proof");
 out.tags.insert(in.tag);out.value-=debit;append(tx.coins);
 }},t.op);return out;
}
}
State apply(const Suite& suite,const Context& c,const Transition& t){
 check(t.version==1&&suite.seed()==setup_seed(c.chain),"suite domain");return apply_impl(suite,suite,c,t);
}
State apply(const OfflineSuite& suite,const Context& c,const Transition& t){
 check(t.version==2&&suite.seed()==OfflineSuite::suite_id(setup_seed(c.chain,2)),"offline suite domain");return apply_impl(suite.values(),suite,c,t);
}
}
