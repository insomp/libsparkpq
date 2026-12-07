#include "compact_codec.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
using namespace compact_wire;
int main(int argc,char** argv) try {
    if(argc!=6)throw std::invalid_argument("usage: compact encode|decode K M INPUT OUTPUT");
    const std::string operation=argv[1];
    require(operation=="encode" || operation=="decode");
    Shape p{unsigned(std::stoul(argv[2])),unsigned(std::stoul(argv[3]))};
    require(std::filesystem::file_size(argv[4]) <= max_frame);
    std::ifstream in(argv[4],std::ios::binary); require(bool(in));
    Bytes src((std::istreambuf_iterator<char>(in)),{});
    auto out=operation=="encode"?encode(src,p):decode(src,p);
    std::ofstream f(argv[5],std::ios::binary); f.write(reinterpret_cast<const char*>(out.data()),std::streamsize(out.size()));
    f.close(); require(bool(f));
    return 0;
} catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
