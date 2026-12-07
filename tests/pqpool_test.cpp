#include <sparkpq/pqpool.hpp>
#include <iostream>
#include <stdexcept>
using namespace sparkpq;using namespace sparkpq::pqpool;
namespace {
int checks=0;
void check(bool b){++checks;if(!b)throw std::runtime_error("check "+std::to_string(checks));}
Id id(Byte x){Id a{};a[0]=x;return a;}
// PUBLICLY FORGEABLE test double. No BLOOM cryptography or anonymity.
class Fake final:public ProofBackend{
public:
 bool supports(const Profile&)const override{return true;}
 bool valid_key(const Profile&,ByteView k)const override{return k.size()==1&&k[0]!=0;}
 bool valid_tag(const Profile&,ByteView t)const override{return t.size()==1;}
 Bytes derive_tag(const Profile&,ByteView s)const override{return {s[0]};}
 Bytes prove(const Statement& s,std::size_t,ByteView)const override{return frame(s);}
 bool verify(const Statement& s,ByteView p)const override{return frame(s)==Bytes(p.begin(),p.end());}
 static Bytes frame(const Statement& s){Bytes out;write_research_statement(s,[&](ByteView b){out.insert(out.end(),b.begin(),b.end());});return out;}
};
Config cfg(){return {id(1),{id(2),1,1,1,256,4096,4096},{5,10},1000,1,Network::Regtest,true};}
void sign(SpendPQ& s,const Pool& pool,const Engine& e){auto msg=pool.message(s);check(bool(msg));for(auto& in:s.inputs){auto r=pool.ring(in.denomination);auto v=e.sign({r},*msg,0,in.signature.tag);check(v.status==Status::Ok&&v.signature);in.signature=*v.signature;}}
Input input(Amount a,Byte tag){return {a,{id(2),id(1),{tag},{}}};}
}
int main(){try{
 auto c=cfg();auto fake=std::make_shared<Fake>();Engine e(c.profile,c.chain,fake);
 const std::map<Id,Amount> funds{{id(3),21},{id(4),11},{id(5),5}};
 Pool p(c,id(9),funds,fake),blocked(c,id(9),funds);auto off=c;off.research_regtest_opt_in=false;Pool disabled(off,id(9),funds,fake);auto main=c;main.network=Network::Mainnet;Pool mainnet(main,id(9),funds,fake);
 MintPQ a{id(3),1,{{10,{1}},{10,{2}}}},b{id(4),1,{{5,{3}},{5,{4}}}};
 Block m{id(10),id(9),1,{a,b}};
 check(blocked.connect(m)==Result::Disabled);check(disabled.connect(m)==Result::Disabled);check(mainnet.connect(m)==Result::Disabled);
 auto bad=a;bad.fee=0;check(p.connect({id(10),id(9),1,{bad}})==Result::Balance);check(p.outstanding()==0&&p.funding_available(id(3)));
 bad=b;bad.coins[0].key={1};check(p.connect({id(10),id(9),1,{a,bad}})==Result::DuplicateKey);check(p.outstanding()==0&&p.funding_available(id(3)));
 check(p.connect({id(10),id(9),1,{a,a}})==Result::Funding);check(p.outstanding()==0);
 SpendPQ premature{id(9),0,{input(10,0)},{},{{10,{42}}}};check(p.connect({id(10),id(9),1,{a,premature}})==Result::Invalid);check(p.outstanding()==0);
 check(p.connect(m)==Result::Ok);check(p.outstanding()==30&&p.released()==2);check(!p.funding_available(id(3)));check(p.ring(10)==Bytes({1,2}));
 SpendPQ t{id(10),0,{input(10,0)},{{5,{5}}},{{5,{42}}}};sign(t,p,e);
 auto inflated=t;inflated.exits[0].amount=6;check(p.connect({id(11),id(10),2,{inflated}})==Result::Balance);
 auto tampered=t;tampered.exits[0].script={43};check(p.connect({id(11),id(10),2,{tampered}})==Result::InvalidProof);
 tampered=t;tampered.coins[0].key={6};check(p.connect({id(11),id(10),2,{tampered}})==Result::InvalidProof);
 auto wrong=t;wrong.anchor=id(9);check(p.connect({id(11),id(10),2,{wrong}})==Result::Invalid);
 check(p.connect({id(11),id(10),2,{t,t}})==Result::DuplicateTag);check(p.outstanding()==30&&!p.spent(Bytes{0}));
 check(p.connect({id(11),id(10),2,{t}})==Result::Ok);check(p.outstanding()==25&&p.released()==7&&p.spent(Bytes{0}));
 // Global tag domain must survive a change of denomination and anchor.
 SpendPQ cross{id(11),0,{input(5,0)},{},{{5,{42}}}};sign(cross,p,e);check(p.connect({id(12),id(11),3,{cross}})==Result::DuplicateTag);
 SpendPQ redeem{id(11),1,{input(5,1)},{},{{4,{42}}}};sign(redeem,p,e);check(p.connect({id(12),id(11),3,{redeem}})==Result::Ok);check(p.outstanding()==20&&p.released()==12);
 check(p.disconnect(id(11))==Result::BadTip);check(p.disconnect(id(12))==Result::Ok);check(!p.spent(Bytes{1})&&p.outstanding()==25);
 check(p.disconnect(id(11))==Result::Ok);check(!p.spent(Bytes{0})&&p.ring(5)==Bytes({3,4})&&p.outstanding()==30);
 check(p.disconnect(id(10))==Result::Ok);check(p.outstanding()==0&&p.released()==0&&p.funding_available(id(3)));
 check(p.connect(m)==Result::Ok);check(p.connect({id(11),id(10),2,{t}})==Result::Ok);
 std::cout<<"PASS "<<checks<<" denomination pool checks (test-only provider)\n";return 0;
}catch(const std::exception& ex){std::cerr<<ex.what()<<'\n';return 1;}}
