// Public-only replay on one exact frame. Launch a fresh process for each worker
// budget; the first iteration rebuilds the deterministic tag-input table.
#include "packed_wire.hpp"
#include <bloom/arith.h>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace fs=std::filesystem;
namespace n=sparkpq::native_bloom;
namespace w=n::threshold::packed_wire;
using Clock=std::chrono::steady_clock;

namespace {
unsigned number(std::string_view text,unsigned lo,unsigned hi) {
    unsigned out{};
    const auto r=std::from_chars(text.data(),text.data()+text.size(),out);
    if(r.ec!=std::errc{} || r.ptr!=text.data()+text.size() || out<lo || out>hi)
        throw std::invalid_argument("invalid numeric benchmark argument");
    return out;
}
n::Bytes read(const fs::path& path,size_t limit) {
    const auto size=fs::file_size(path);
    if(!size || size>limit) throw std::invalid_argument("invalid public fixture length");
    n::Bytes result(size);
    std::ifstream f(path,std::ios::binary);
    if(!f.read(reinterpret_cast<char*>(result.data()),result.size()) || f.peek()!=EOF)
        throw std::runtime_error("failed to read public fixture");
    return result;
}
double ms(Clock::time_point a,Clock::time_point b) {
    return std::chrono::duration<double,std::milli>(b-a).count();
}
}
int main(int argc,char** argv) try {
    if(argc!=5) throw std::invalid_argument("usage: packed_verify_profile PUBLIC_DIR DEPTH RECURSION_WORKERS WARM_REPLAYS");
    const fs::path dir=argv[1];
    const auto k=number(argv[2],0,7), workers=number(argv[3],1,4), warm=number(argv[4],1,20);
    const auto context=w::decode_context(read(dir/"context.bin",1024*1024));
    const auto frame=read(dir/"spend.bin",w::spend_limit);
    std::vector<n::threshold::FundedCoin> coins;
    for(const char* name:{"note-0.bin","note-1.bin"})
        coins.push_back(w::decode_coin(read(dir/name,w::encoded_coin_bytes)));
    const auto start=Clock::now();
    const n::OfflineSuite suite(w::setup_seed(context.chain));
    const auto setup_ms=ms(start,Clock::now());
    bloom::DistinctBenchWorkerScope budget(workers);
    std::cout<<"depth,recursive_workers,iteration,cache,frame_bytes,setup_ms,decode_verify_ms\n";
    for(unsigned iteration=0;iteration<=warm;++iteration) {
        const auto a=Clock::now();
        const auto spend=w::decode_spend(frame);
        if(!w::verify_benchmark(suite,context,coins,spend,k,k!=0))
            throw std::runtime_error("stored joint spend failed public verification");
        std::cout<<k<<','<<workers<<','<<iteration<<','<<(iteration?"warm":"cold")<<','
                 <<frame.size()<<','<<std::fixed<<std::setprecision(3)<<setup_ms<<','
                 <<ms(a,Clock::now())<<'\n';
    }
} catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
