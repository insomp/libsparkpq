#include <sparkpq/research.hpp>
#include <iostream>
#include <stdexcept>
using namespace sparkpq;
using namespace sparkpq::research;
namespace {
Id id(Byte x){Id a{};a[0]=x;return a;}
Profile p(){return {id(1),1,1,1,64,4096,8192};}
void check(bool b){if(!b)throw std::runtime_error("research check failed");}
// Publicly forgeable test double, NEVER cryptography.
class Fake final:public ProofBackend {
public:
 bool supports(const Profile&)const override{return true;}
 bool valid_key(const Profile&,ByteView k)const override{return k.size()==1;}
 bool valid_tag(const Profile&,ByteView k)const override{return k.size()==1;}
 Bytes derive_tag(const Profile&,ByteView s)const override{return {s[0]};}
 Bytes prove(const Statement& s,std::size_t,ByteView)const override{return bytes(s);}
 bool verify(const Statement& s,ByteView v)const override{return bytes(s)==Bytes(v.begin(),v.end());}
 static Bytes bytes(const Statement& s){Bytes out;write_research_statement(s,[&](ByteView b){out.insert(out.end(),b.begin(),b.end());});return out;}
};
class Covers final:public CoverSets{
public:std::shared_ptr<const Bytes> resolve(const Id& a,std::uint64_t)const override{
 if(a==id(3))return std::make_shared<const Bytes>(Bytes{0,1});
 if(a==id(4))return std::make_shared<const Bytes>(Bytes{1,0});
 return {};
}};
// Fake monetary verification exercises rejection only. Not a balance proof.
class Money final:public MonetaryVerifier{
public:bool verify(const Spend& s,ByteView,const std::vector<VerifiedTag>&,std::uint64_t)const override{return s.balance_proof==Bytes{42};}
};
Spend spend(const Engine& e,Byte s,Byte anchor=3){
 Spend t{1,2,{{id(anchor),{id(1),id(2),{s},{}}}},{{7}}, {42}};
 auto m=message(t,e,{});check(bool(m));Bytes keys=anchor==3?Bytes{0,1}:Bytes{1,0};
 auto r=e.sign({keys},*m,anchor==3?s:1-s,Bytes{s});check(r.status==Status::Ok);t.inputs[0].signature=*r.signature;return t;
}
}
int main(){try{
 const Engine e(p(),id(2),std::make_shared<Fake>()); const Engine disabled(p(),id(2));
 auto c=std::make_shared<Covers>();auto m=std::make_shared<Money>();
 auto a=spend(e,0), b=spend(e,1), cross=spend(e,0,4);
 Ledger l(e,{Network::Regtest,true,1},{},c,m,id(9));
 Ledger locked(e,{Network::Mainnet,true,0},{},c,m,id(9));
 Ledger testnet(e,{Network::Testnet,true,0},{},c,m,id(9));
 Ledger inactive(e,{Network::Regtest,true,2},{},c,m,id(9));
 Ledger no_proof(disabled,{Network::Regtest,true,1},{},c,m,id(9));
 Ledger no_money(e,{Network::Regtest,true,1},{},c,{},id(9));
 Block first{id(10),id(9),1,{a}};
 check(locked.connect(first)==Result::Disabled);check(testnet.connect(first)==Result::Disabled);
 check(inactive.connect(first)==Result::Disabled);check(no_proof.connect(first)==Result::Disabled);check(no_money.connect(first)==Result::Disabled);
 auto invalid=b;invalid.balance_proof={0};
 check(l.connect({id(10),id(9),1,{a,invalid}})==Result::InvalidProof);check(!l.spent(Bytes{0})&&l.height()==0);
 check(l.connect({id(10),id(9),1,{a,cross}})==Result::DuplicateTag);check(l.height()==0);
 auto tampered=a;tampered.fee++;check(l.connect({id(10),id(9),1,{tampered}})==Result::InvalidProof);
 tampered=a;tampered.outputs[0][0]++;check(l.connect({id(10),id(9),1,{tampered}})==Result::InvalidProof);
 tampered=a;tampered.inputs[0].anchor=id(8);check(l.connect({id(10),id(9),1,{tampered}})==Result::MissingCoverSet);
 tampered=a;tampered.inputs[0].signature.proof[0]^=1;check(l.connect({id(10),id(9),1,{tampered}})==Result::InvalidProof);
 check(l.connect(first)==Result::Ok);check(l.spent(Bytes{0}));
 check(l.connect({id(11),id(10),2,{cross}})==Result::DuplicateTag);
 check(l.connect({id(11),id(9),2,{b}})==Result::BadTip);
 check(l.connect({id(11),id(10),2,{b}})==Result::Ok);check(l.spent(Bytes{1}));
 check(l.disconnect(id(10))==Result::BadTip);check(l.disconnect(id(11))==Result::Ok);check(!l.spent(Bytes{1})&&l.spent(Bytes{0}));
 check(l.disconnect(id(10))==Result::Ok);check(!l.spent(Bytes{0})&&l.height()==0);
 check(l.connect({id(12),id(9),1,{cross}})==Result::Ok);
 Limits lim;lim.ring_bytes=1;Ledger limited(e,{Network::Regtest,true,1},lim,c,m,id(9));check(limited.connect(first)==Result::ResourceLimit);
 std::cout<<"PASS research transaction and reorg tests\n";return 0;
 }catch(const std::exception& ex){std::cerr<<ex.what()<<'\n';return 1;}}
