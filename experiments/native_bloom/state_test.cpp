#include "state.hpp"
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <chrono>
using namespace sparkpq::native_bloom;
using namespace sparkpq::native_bloom::state;
namespace {unsigned count=0;void check(bool b){if(!b)throw std::runtime_error("state check "+std::to_string(count+1));++count;}
Seed seed(unsigned x){Seed s{};s[0]=uint8_t(x);s[1]=uint8_t(x>>8);s[2]=7;return s;}}
int main(){auto dir=std::filesystem::temp_directory_path()/("pqjournal-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));try{
 check(std::filesystem::create_directory(dir));auto db=(dir/"chain.sqlite").string();
 Suite s(seed(1));auto chain=seed(2),genesis=seed(3),fund=funding_id(chain,seed(10),4);check(fund!=funding_id(chain,seed(10),5));check(fund!=funding_id(seed(9),seed(10),4));
 std::map<Seed,Amount> funds{{fund,10001}};
 auto owned=s.coin(10000,seed(11),seed(12),Bytes{7});Block block;
 {Journal j(db,s,chain,genesis,funds);MintPQ mint{fund,1,{owned.coin},{}};
  auto msg=j.pool().message(mint);mint.value_proof=s.prove_values({},mint.coins,10001,1,{owned.opening},msg,seed(13));
  block={seed(20),genesis,1,{mint}};auto wire=encode(block);check(encode(decode(wire))==wire);
  auto bad=wire;bad.push_back(0);bool rejected=false;try{(void)decode(bad);}catch(...){rejected=true;}check(rejected);
  for(size_t n=0;n<32;++n){auto truncated=Bytes(wire.begin(),wire.begin()+n);rejected=false;try{(void)decode(truncated);}catch(...){rejected=true;}check(rejected);}
  check(j.admit(mint)==Result::Ok&&j.pending()==1);check(j.admit(mint)==Result::Funding);check(j.pool().outstanding()==0);
  check(j.connect(block)==Result::Ok&&j.pending()==0);check(j.pool().outstanding()==10000&&!j.pool().funding_available(fund));}
 {Journal j(db,s,chain,genesis,funds);check(j.pool().height()==1&&j.pool().outstanding()==10000);check(j.disconnect(seed(20))==Result::Ok);check(j.pool().funding_available(fund));}
 {Journal j(db,s,chain,genesis,funds);check(j.pool().height()==0&&j.pool().outstanding()==0);check(j.connect(block)==Result::Ok);
  for(unsigned i=2;i<=67;++i)check(j.connect({seed(100+i),j.pool().tip(),i,{}})==Result::Ok);
  for(unsigned i=67;i>=2;--i)check(j.disconnect(seed(100+i))==Result::Ok);
  check(j.pool().height()==1&&j.pool().outstanding()==10000);}
 bool bad_config=false;try{Journal j(db,s,seed(8),genesis,funds);}catch(...){bad_config=true;}check(bad_config);
 std::filesystem::remove_all(dir);std::cout<<"PASS "<<count<<" durable-state and wire checks\n";return 0;
}catch(const std::exception& e){std::filesystem::remove_all(dir);std::cerr<<e.what()<<'\n';return 1;}}
