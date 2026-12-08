#include "native.hpp"
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
using namespace sparkpq::native_bloom;
// TEST ONLY: use a regtest-observed outpoint as an authenticated lab fixture.
// This tool does not connect to Firo chainstate and cannot mint on chain.
namespace {
Seed hex(const std::string& h){
 if(h.size()!=64)throw std::invalid_argument("32-byte hex");
 auto digit=[](char c)->uint8_t{if(c>='0'&&c<='9')return uint8_t(c-'0');if(c>='a'&&c<='f')return uint8_t(c-'a'+10);throw std::invalid_argument("hex");};
 Seed s{};for(size_t i=0;i<32;++i)s[i]=uint8_t((digit(h[i*2])<<4)|digit(h[i*2+1]));return s;
}
Seed seed(unsigned n){Seed s{};s[0]=uint8_t(n);s[1]=0x89;return s;}
void check(bool b){if(!b)throw std::runtime_error("funding regression");}
uint64_t integer(const char* arg){std::string a(arg);size_t pos=0;if(a.empty()||a.find_first_not_of("0123456789")!=std::string::npos)throw std::invalid_argument("integer");auto v=std::stoull(a,&pos);if(pos!=a.size())throw std::invalid_argument("integer");return v;}
}
int main(int argc,char**argv){try{
 if(argc!=5)throw std::invalid_argument("usage: funding_probe chain_internal_hex txid_internal_hex vout amount_atomic");
 const auto chain=hex(argv[1]),txid=hex(argv[2]);auto output=integer(argv[3]),amount=integer(argv[4]);
 check(output<=std::numeric_limits<uint32_t>::max()&&amount>1&&amount<=MAX_AMOUNT);
 auto id=funding_id(chain,txid,uint32_t(output));
 check(id!=funding_id(chain,txid,uint32_t(output)^1U));
 Suite s(seed(1));LabPool pool(s,chain,seed(2),{{id,amount}});
 auto owner=s.coin(amount-1,seed(3),seed(4),Bytes{1});
 MintPQ t{id,1,{owner.coin},{}};
 const auto msg=pool.message(t);t.value_proof=s.prove_values({},t.coins,amount,1,{owner.opening},msg,seed(5));
 Block b{seed(6),pool.tip(),1,{t}};
 check(pool.connect(b)==Result::Ok&&pool.outstanding()==amount-1);
 check(pool.connect({seed(7),pool.tip(),2,{t}})==Result::Funding);
 check(pool.disconnect(seed(6))==Result::Ok&&pool.funding_available(id)&&pool.outstanding()==0);
 std::cout<<"PASS observed legacy funding fixture -> native MintPQ proof -> replay rejection -> rollback, atomic amount="<<amount<<"\n";
 return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
