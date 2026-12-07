#include <sparkpq/stern.hpp>
#include <sparkpq/research.hpp>
#include <iostream>
#include <stdexcept>
using namespace sparkpq;
using namespace sparkpq::research;
namespace {
int checks=0;
void check(bool b){++checks;if(!b)throw std::runtime_error("check "+std::to_string(checks));}
Id id(Byte x){Id a{};a[0]=x;return a;}
class Covers final:public CoverSets{public:std::map<Id,std::shared_ptr<const Bytes>> sets;std::shared_ptr<const Bytes> resolve(const Id& a,std::uint64_t)const override{auto i=sets.find(a);return i==sets.end()?nullptr:i->second;}};
// Deliberately non-cryptographic monetary stub, only in test executable.
class Money final:public MonetaryVerifier{public:bool verify(const Spend& s,ByteView,const std::vector<VerifiedTag>&,std::uint64_t)const override{return s.balance_proof==Bytes{42};}};
Bytes ring(const stern::Backend& b,std::initializer_list<Bytes> keys){Bytes out;for(auto& k:keys){auto pk=b.public_key(k);out.insert(out.end(),pk.begin(),pk.end());}return out;}
Spend tx(const Engine& e,const stern::Backend& b,ByteView ring,Id anchor,std::size_t index,ByteView secret){Spend s{1,2,{{anchor,{e.profile().parameter_id,e.chain_id(),b.derive_tag(e.profile(),secret),{}}}},{{7}},{42}};auto msg=message(s,e,{});check(bool(msg));auto signed_tx=e.sign({ring},*msg,index,secret);check(signed_tx.status==Status::Ok&&signed_tx.signature);s.inputs[0].signature=*signed_tx.signature;return s;}
}
int main(){try{
 const auto b=std::make_shared<stern::Backend>(257,stern::Matrix{{7,2,3},{1,13,17}},stern::Matrix{{19,23,29},{31,37,41}});
 const auto p=b->profile();const Engine e(p,id(2),b),other_chain(p,id(9),b);const Bytes s{1,0,1},t{0,1,0},w{1,1,0};const auto r=ring(*b,{s,t,w}),r2=ring(*b,{w,t,s});const Bytes m{4,5},m2{4,6};
 auto a=e.sign({r},m,0,s),c=e.sign({r2},m2,2,s),z=e.sign({r},m,1,t);check(a.signature&&c.signature&&z.signature);auto av=e.verify({r},m,*a.signature),cv=e.verify({r2},m2,*c.signature),zv=e.verify({r},m,*z.signature);check(av.tag&&cv.tag&&zv.tag);check(linked(*av.tag,*cv.tag));check(!linked(*av.tag,*zv.tag));check(a.signature->proof!=c.signature->proof);check(e.verify({r},m2,*a.signature).status!=Status::Ok);check(e.verify({r2},m,*a.signature).status!=Status::Ok);check(other_chain.verify({r},m,*a.signature).status!=Status::Ok);auto bad=*a.signature;bad.chain_id=id(9);check(other_chain.verify({r},m,bad).status!=Status::Ok);bad=*a.signature;bad.tag=z.signature->tag;check(e.verify({r},m,bad).status!=Status::Ok);bad=*a.signature;bad.proof[0]^=1;check(e.verify({r},m,bad).status!=Status::Ok);bad=*a.signature;bad.proof.back()^=1;check(e.verify({r},m,bad).status!=Status::Ok);bad=*a.signature;bad.proof.pop_back();check(e.verify({r},m,bad).status!=Status::Ok);bad=*a.signature;bad.proof.push_back(0);check(e.verify({r},m,bad).status!=Status::Ok);check(!e.sign({r},m,1,s).signature);check(!e.sign({r},m,0,Bytes{2,0,1}).signature);check(!e.sign({ring(*b,{s,s,t})},m,0,s).signature);check(b->valid_key(p,b->public_key(b->generate_secret())));auto encoded=encode_research_signature(p,id(2),*a.signature);check(decode_research_signature(p,id(2),encoded)->proof==a.signature->proof);
 auto covers=std::make_shared<Covers>();covers->sets[id(3)]=std::make_shared<const Bytes>(r);covers->sets[id(4)]=std::make_shared<const Bytes>(r2);auto money=std::make_shared<Money>();Limits limits;limits.field_bytes=4096;Ledger l(e,{Network::Regtest,true,1},limits,covers,money,id(10));auto first=tx(e,*b,r,id(3),0,s),repeat=tx(e,*b,r2,id(4),2,s),second=tx(e,*b,r,id(3),1,t);check(l.connect({id(11),id(10),1,{first,repeat}})==Result::DuplicateTag);check(l.height()==0);check(l.connect({id(11),id(10),1,{first}})==Result::Ok);check(l.connect({id(12),id(11),2,{repeat}})==Result::DuplicateTag);auto tampered=second;tampered.fee++;check(l.connect({id(12),id(11),2,{tampered}})==Result::InvalidProof);check(l.connect({id(12),id(11),2,{second}})==Result::Ok);check(l.disconnect(id(12))==Result::Ok);check(l.disconnect(id(11))==Result::Ok);check(l.connect({id(13),id(10),1,{repeat}})==Result::Ok);Ledger mainnet(e,{Network::Mainnet,true,0},limits,covers,money,id(10));check(mainnet.connect({id(11),id(10),1,{first}})==Result::Disabled);
 std::cout<<"PASS "<<checks<<" checks; proof bytes (3-member toy ring): "<<a.signature->proof.size()<<"\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
