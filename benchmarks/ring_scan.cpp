#include <sparkpq/protocol.hpp>
#include <chrono>
#include <iostream>
#include <limits>
#include <string>
using namespace sparkpq;
int main(int argc,char** argv){try{
 const unsigned long long cap=argc>1?std::stoull(argv[1]):(1ULL<<26);
 std::cout<<"members,raw_ring_bytes,streamed_bytes,statement_us,status\n";
 for(const std::size_t n:{64U,1024U,65536U,1048576U,16777216U}){
  const auto bytes=std::uint64_t(n)*256;
  if(bytes>cap||bytes>std::numeric_limits<std::size_t>::max()){
   std::cout<<n<<','<<bytes<<",0,0,skipped_budget\n";continue;
  }
  Id p{},c{};p[0]=1;c[0]=2;const Profile profile{p,256,256,32,RESEARCH_MAX_RING_MEMBERS,1024,32768};
  const Bytes ring(static_cast<std::size_t>(bytes),0), tag(256,0), msg{1};
  const Statement s{profile,c,{ring},msg,tag};
  std::uint64_t count=0; volatile std::uint64_t sum=0;
  auto start=std::chrono::steady_clock::now();
  write_research_statement(s,[&](ByteView chunk){count+=chunk.size();for(auto b:chunk)sum=sum+b;});
  auto us=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count();
  std::cout<<n<<','<<bytes<<','<<count<<','<<us<<",synthetic_scan_only\n";
 }
 return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
