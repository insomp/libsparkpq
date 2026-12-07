#include "carrier.hpp"
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <algorithm>

using namespace sparkpq::native_bloom;
namespace pc=carrier;
namespace {
void need(bool ok,const char* s){if(!ok)throw std::runtime_error(s);}
uint64_t num(const std::string& s){need(!s.empty()&&s.find_first_not_of("0123456789")==s.npos,"integer");return std::stoull(s);}
Bytes hex(const std::string& h){
 need(h.size()%2==0&&h.size()<=2*pc::MAX_PAYLOAD,"hex length");Bytes b;
 auto d=[](char c)->unsigned{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;throw std::runtime_error("hex");};
 for(size_t i=0;i<h.size();i+=2)b.push_back(uint8_t((d(h[i])<<4)|d(h[i+1])));return b;
}
std::string hexstr(const Bytes& b){const char* h="0123456789abcdef";std::string s;for(auto c:b){s.push_back(h[c>>4]);s.push_back(h[c&15]);}return s;}
pc::Context ctx(const std::string& h){auto b=hex(h);need(b.size()>=74,"context");pc::Context c;
 std::copy_n(b.begin(),32,c.chain.begin());for(unsigned i=0;i<8;++i)c.funding|=uint64_t(b[32+i])<<(8*i);
 need(b[40]<=1&&b[41]>=1&&b[41]<=16&&b.size()==42+32*size_t(b[41]),"context encoding");c.bootstrap=b[40];
 for(unsigned i=0;i<b[41];++i){Seed s{};std::copy_n(b.begin()+42+32*i,32,s.begin());c.prevouts.push_back(s);}return c;}
Bytes load(const std::string& p){std::ifstream f(p,std::ios::binary|std::ios::ate);need(bool(f),"state file");auto n=f.tellg();need(n>=0&&n<=std::streamoff(pc::MAX_PAYLOAD),"state length");Bytes b(static_cast<size_t>(n));f.seekg(0);f.read(reinterpret_cast<char*>(b.data()),n);need(bool(f),"read");return b;}
void save(const std::string& p,const Bytes& b){std::ofstream f(p,std::ios::binary|std::ios::trunc);f.write(reinterpret_cast<const char*>(b.data()),b.size());need(bool(f),"write");}
Seed seed(unsigned i,unsigned domain){Seed s{};for(unsigned j=0;j<4;++j)s[j]=uint8_t(i>>(8*j));s[4]=uint8_t(domain);s[5]=0x89;return s;}
Owned owned(const Suite& s,unsigned i,Amount a){return s.coin(a,seed(i,1),seed(i,2),Bytes{1});}
}
int main(int argc,char**argv){try{
 // Deterministic fixture tool: NOT a wallet, never use with real funds.
 need(argc>=7,"usage: carrier_tool mint|redeem|transfer context before-state after-state fee ...");
 auto c=ctx(argv[2]);Suite suite(pc::setup_seed(c.chain));pc::State before;
 if(std::string(argv[3])!="-")before=pc::decode(load(argv[3])).before;
 const auto fee=num(argv[5]);std::string method=argv[1];pc::Transition t;t.before=before;
 if(method=="mint"){
    need(argc==7&&c.funding>fee+1,"mint args");auto idx=num(argv[6]);need(idx<10000,"index");
    auto a=owned(suite,unsigned(idx),(c.funding-fee)/2),b=owned(suite,unsigned(idx+1),c.funding-fee-a.opening.amount);
    MintPQ m{pc::funding(c),fee,{a.coin,b.coin},{}};t.op=m;
    m.value_proof=suite.prove_values({},m.coins,c.funding,fee,{a.opening,b.opening},pc::message(c,t),seed(unsigned(idx),3));t.op=std::move(m);
 }else{
    need(argc==9,"spend args: index amount scripthex|newindex");auto idx=num(argv[6]),amount=num(argv[7]);need(idx<before.coins.size()&&amount>fee&&before.coins.size()>=64,"spend index/value");
    auto o=owned(suite,unsigned(idx),amount);SpendPQ s;s.anchor=pc::root(c.chain,before);s.fee=fee;s.cover_start=std::min<size_t>(idx,before.coins.size()-64);s.cover_count=64;
    auto fresh=suite.blind(amount,seed(unsigned(idx),4));s.inputs={{suite.tag(o.secret),suite.commit(fresh),{}}};
    std::vector<Opening> openings{fresh};Amount public_out=fee;
    if(method=="redeem"){s.exits={{amount-fee,hex(argv[8])}};public_out=amount;}
    else{need(method=="transfer","unknown operation");auto next=num(argv[8]);need(next<10000,"new index");auto to=owned(suite,unsigned(next),amount-fee);s.coins={to.coin};openings.push_back(to.opening);}
    t.op=s;auto msg=pc::message(c,t);std::vector<Coin> ring(before.coins.begin()+s.cover_start,before.coins.begin()+s.cover_start+64);
    s.inputs[0].proof=suite.sign_member(ring,{idx-s.cover_start,o,fresh},s.inputs[0],msg,seed(unsigned(idx),5));
    s.value_proof=suite.prove_values({s.inputs[0].refreshed},s.coins,0,public_out,openings,msg,seed(unsigned(idx),6));t.op=std::move(s);
 }
 auto after=pc::apply(suite,c,t);save(argv[4],pc::encode({after,MintPQ{}}));std::cout<<hexstr(pc::encode(t))<<"\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
