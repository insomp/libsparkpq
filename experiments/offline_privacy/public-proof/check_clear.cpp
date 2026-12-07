#include "privacy_relation.hpp"
#include <bit>
#include <fstream>
#include <iostream>
#include <iterator>
struct Clear {
    size_t gates=0;
    uint64_t constant(uint64_t x) {return x;}
    uint64_t xor_(uint64_t a,uint64_t b){return a^b;}
    uint64_t and_(uint64_t a,uint64_t b){++gates;return a&b;}
    uint64_t not_(uint64_t a){return ~a;}
    uint64_t rotl(uint64_t a,unsigned r){return std::rotl(a,int(r));}
    uint64_t shr(uint64_t a,unsigned r){return a>>r;}
    uint64_t shl(uint64_t a,unsigned r){return a<<r;}
    uint64_t mask(uint64_t a,uint64_t m){return a&m;}
};
static std::vector<uint8_t> read_file(const char* path) {
    std::ifstream f(path,std::ios::binary);
    if (!f) throw std::runtime_error("input file missing");
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(f), {});
}
int main(int argc,char**argv){
    if(argc!=3) return 2;
    try{
        auto public_data=read_file(argv[1]),secret=read_file(argv[2]);
        std::vector<uint64_t> words(secret.begin(),secret.end());
        Clear ops;
        auto got=privacy_relation::Circuit<Clear,uint64_t>(ops).run(words,public_data);
        auto want=privacy_relation::expected(public_data);
        auto same=[&](size_t start) {return std::equal(got.begin()+start,got.begin()+start+6,want.begin()+start);};
        std::cout<<"expected_root_matches="<<same(0)<<" expected_KMAC256_matches="<<same(6)
                 <<" and_word_gates="<<ops.gates<<" and_bit_gates="<<64*ops.gates<<"\n";
        return got==want ? 0 : 1;
    }catch(const std::exception& e){ std::cerr<<e.what()<<"\n";return 2;}
}
