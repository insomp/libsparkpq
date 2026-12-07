#include <string>
#include <sparkpq/confidential.hpp>
#include <algorithm>
#include <iostream>
#include <stdexcept>
using namespace sparkpq;using namespace sparkpq::confidential;
namespace {
int checks=0;
void check(bool x){++checks;if(!x)throw std::runtime_error("check "+std::to_string(checks));}
Id id(Byte x){Id a{};a[0]=x;return a;}
Bytes frame(const Statement& s){Bytes out;write_research_statement(s,[&](ByteView b){out.insert(out.end(),b.begin(),b.end());});return out;}
// Publicly forgeable test doubles; commitments disclose amounts in tests only.
class FakeBloom final:public LinkedBloomBackend{
public:
 bool supports(const Profile&)const override{return true;}
 bool supports_linkage(const Config& c)const override{return c.selector_bytes==1;}
 bool valid_selector(const Config&,ByteView d)const override{return d.size()==1&&d[0]!=0;}
 // Test-only identity encoding; NOT a hiding selector or actual BLOOM.
 bool verify_linked(const Config&,const Statement& s,ByteView d,ByteView p)const override{return d.size()==1&&s.tag.size()==1&&d[0]==s.tag[0]&&verify(s,p);}
 bool valid_key(const Profile&,ByteView k)const override{return k.size()==1&&k[0]!=0;}
 bool valid_tag(const Profile&,ByteView t)const override{return t.size()==1&&t[0]!=0;}
 Bytes derive_tag(const Profile&,ByteView s)const override{return {s[0]};}
 Bytes prove(const Statement& s,std::size_t,ByteView)const override{return frame(s);}
 bool verify(const Statement& s,ByteView p)const override{return std::find(s.ring.keys.begin(),s.ring.keys.end(),s.tag[0])!=s.ring.keys.end()&&frame(s)==Bytes(p.begin(),p.end());}
};
Bytes amount(Amount a){Bytes b;for(unsigned i=0;i<8;++i)b.push_back(static_cast<Byte>(a>>(8*i)));return b;}
Amount reveal(const Coin& c){Amount a=0;for(unsigned i=0;i<8;++i)a|=Amount(c.commitment.at(i))<<(8*i);return a;}
Coin coin(Byte key,Amount a){return {{key},amount(a),{42, key}};}
class FakeValues final:public ValueVerifier{
 static bool add(Amount& total,Amount a,Amount limit){if(a>limit-total)return false;total+=a;return true;}
 static bool outputs(Amount& total,const std::vector<Coin>& coins,Amount limit){for(auto& c:coins){auto a=reveal(c);if(a==0||!add(total,a,limit))return false;}return true;}
public:
 bool supports(const Config&)const override{return true;}
 bool verify_mint(const Config& c,const MintPQ& tx,Amount funding,ByteView msg)const override{Amount sum=tx.fee;return tx.value_proof==Bytes(msg.begin(),msg.end())&&outputs(sum,tx.coins,c.max_money)&&sum==funding;}
 bool verify_spend(const Config& c,const SpendPQ& tx,const std::vector<Coin>& ring,const std::vector<VerifiedTag>& tags,ByteView msg)const override{
   if(tx.value_proof!=Bytes(msg.begin(),msg.end())||tags.size()!=tx.inputs.size())return false;
   Amount in=0,out=tx.fee;
   // Toy identity tag=key is NOT private; models same-coin linkage only.
   for(std::size_t j=0;j<tags.size();++j){auto& t=tags[j];auto k=t.bytes();if(tx.selectors[j]!=Bytes(k.begin(),k.end()))return false;auto it=std::find_if(ring.begin(),ring.end(),[&](auto& coin){return coin.key==Bytes(k.begin(),k.end());});if(it==ring.end()||!add(in,reveal(*it),c.max_money))return false;}
   for(auto& p:tx.exits)if(!add(out,p.amount,c.max_money))return false;
   return outputs(out,tx.coins,c.max_money)&&in==out;
 }
};
Config config(){return {id(1),id(8),{id(2),1,1,1,256,65536,4096},2100000000000000ULL,8,128,65536,1,Network::Regtest,true,1};}
Signature input(Byte k){return {id(2),id(1),{k},{}};}
void prove(MintPQ& t,const Pool& p){auto m=p.message(t);check(bool(m));t.value_proof=*m;}
void prove(SpendPQ& t,const Pool& p,const Config& c){if(t.selectors.empty())for(const auto& in:t.inputs)t.selectors.push_back(in.tag);auto m=p.message(t);check(bool(m));auto keys=p.ring_keys();for(auto& in:t.inputs){Statement s{c.profile,c.chain,{keys},*m,in.tag};in.proof=frame(s);}t.value_proof=*m;}
}
int main(){try{
 auto c=config();auto bloom=std::make_shared<FakeBloom>();auto vals=std::make_shared<FakeValues>();
 // Arbitrary FIRO atomic units, including a one-unit output, never denomination buckets.
 const Amount a=123456789,b=987654321,fee=1000,total=a+b+fee;
 const std::map<Id,Amount> funds{{id(3),total},{id(4),11}};
 Pool p(c,id(9),funds,bloom,vals),no_bloom(c,id(9),funds,{},vals),no_values(c,id(9),funds,bloom);
 auto cfg=c;cfg.network=Network::Mainnet;Pool main(cfg,id(9),funds,bloom,vals);
 cfg.network=Network::Testnet;Pool testnet(cfg,id(9),funds,bloom,vals);
 MintPQ mint{id(3),fee,{coin(1,a),coin(2,b)},{}};prove(mint,p);Block first{id(10),id(9),1,{mint}};
 check(no_bloom.connect(first)==Result::Disabled);check(no_values.connect(first)==Result::Disabled);check(main.connect(first)==Result::Disabled);check(testnet.connect(first)==Result::Disabled);
 auto bad=mint;bad.coins[0].commitment=amount(a+1);prove(bad,p);check(p.connect({id(10),id(9),1,{bad}})==Result::InvalidProof);
 bad=mint;bad.coins[0].commitment=amount(0);bad.coins[1].commitment=amount(a+b);prove(bad,p);check(p.connect({id(10),id(9),1,{bad}})==Result::InvalidProof);
 bad=mint;bad.coins[0].commitment=amount(c.max_money+1);prove(bad,p);check(p.connect({id(10),id(9),1,{bad}})==Result::InvalidProof);
 bad=mint;bad.coins[1].key={1};prove(bad,p);check(p.connect({id(10),id(9),1,{bad}})==Result::DuplicateKey);
 bad=mint;bad.coins[0].note={};check(!p.message(bad));
 bad=mint;bad.value_proof={};check(p.connect({id(10),id(9),1,{bad}})==Result::Invalid);
 check(p.connect({id(10),id(9),1,{mint,mint}})==Result::Funding);check(p.outstanding()==0&&p.funding_available(id(3)));
 check(p.connect(first)==Result::Ok);check(p.outstanding()==a+b&&p.released()==fee&&p.ring_keys()==Bytes({1,2}));
 // One mixed-value anonymity set. Spend 1.23456789 FIRO and make two fresh outputs.
 SpendPQ s{id(10),10,{input(1)},{coin(3,1),coin(4,100000001)},{{a-100000012,{42}}},{}};prove(s,p,c);
 auto bads=s;bads.selectors.clear();check(!p.message(bads));
 bads=s;bads.selectors={{2}};prove(bads,p,c);check(p.connect({id(11),id(10),2,{bads}})==Result::InvalidProof);
 bads=s;bads.coins[1].commitment=amount(100000002);prove(bads,p,c);check(p.connect({id(11),id(10),2,{bads}})==Result::InvalidProof);
 // Attack: authorize the low-value coin while claiming the higher-value coin's balance.
 bads={id(10),10,{input(1)},{coin(3,b-10)},{},{}};prove(bads,p,c);check(p.connect({id(11),id(10),2,{bads}})==Result::InvalidProof);
 bads=s;bads.coins[0].note[0]^=1;check(p.connect({id(11),id(10),2,{bads}})==Result::InvalidProof);
 bads=s;bads.exits[0].script={43};check(p.connect({id(11),id(10),2,{bads}})==Result::InvalidProof);
 bads=s;bads.value_proof[0]^=1;check(p.connect({id(11),id(10),2,{bads}})==Result::InvalidProof);
 bads=s;bads.anchor=id(9);check(!p.message(bads));
 check(p.connect({id(11),id(10),2,{s,s}})==Result::DuplicateTag);check(p.outstanding()==a+b&&!p.spent(Bytes{1}));
 check(p.connect({id(11),id(10),2,{s}})==Result::Ok);check(p.coin_count()==4&&p.spent(Bytes{1}));check(p.outstanding()==b+100000002);
 SpendPQ repeat{id(11),0,{input(1)},{},{{a,{42}}},{}};prove(repeat,p,c);check(p.connect({id(12),id(11),3,{repeat}})==Result::DuplicateTag);
 SpendPQ both{id(11),1,{input(2),input(3)},{coin(5,b)},{},{}};prove(both,p,c);check(p.connect({id(12),id(11),3,{both}})==Result::Ok);check(p.outstanding()==b+100000001&&p.spent(Bytes{2})&&p.spent(Bytes{3}));
 check(p.disconnect(id(11))==Result::BadTip);check(p.disconnect(id(12))==Result::Ok);check(!p.spent(Bytes{2})&&!p.spent(Bytes{3})&&p.coin_count()==4);
 check(p.disconnect(id(11))==Result::Ok);check(p.coin_count()==2&&!p.spent(Bytes{1})&&p.outstanding()==a+b);
 check(p.disconnect(id(10))==Result::Ok);check(p.coin_count()==0&&p.outstanding()==0&&p.released()==0&&p.funding_available(id(3)));
 check(p.connect(first)==Result::Ok);check(p.connect({id(11),id(10),2,{s}})==Result::Ok);
 std::cout<<"PASS "<<checks<<" arbitrary amount and selector-linkage checks (forgeable test-only providers)\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
