#include "diversified_kyber.hpp"
#include <openssl/sha.h>
#include <algorithm>
#include <iostream>
#include <numeric>
#include <stdexcept>
#include <string>

namespace {
namespace dk=sparkpq::shielded::dk;
void check(bool ok,const char* why) { if(!ok) throw std::runtime_error(why); }

template<class T> std::string hash(const T& in) {
    std::array<uint8_t,SHA256_DIGEST_LENGTH> digest{};
    SHA256(in.data(),in.size(),digest.data());
    std::string result;
    constexpr char digits[]="0123456789abcdef";
    for(auto b:digest) { result.push_back(digits[b>>4]); result.push_back(digits[b&15]); }
    return result;
}

void vectors() {
    dk::Key z{},error{},m{};
    dk::D address{};
    std::iota(z.begin(),z.end(),0);
    std::iota(error.begin(),error.end(),32);
    std::iota(m.begin(),m.end(),64);
    std::iota(address.begin(),address.end(),0);
    const auto pub=dk::public_key(z,error,address);
    const auto ct=dk::encrypt(pub,address,m);
    // Generated separately using mlkem-native's portable polynomial arithmetic,
    // CBD2 sampling, FIPS matrix/encoding functions and Python SHAKE256.
    check(hash(pub)=="7987f6d128a3fa94121fb159b2642e1a192f8fa25b30644f530914235cd9f727","public vector");
    check(hash(ct)=="adc944da52546c49a46b5fb8922ea4d2340cb76c3aa29f688fffa0259e802625","cipher vector");
    check(dk::decrypt(z,ct)==m,"reference decryption");
    check(dk::encrypt(pub,address,dk::decrypt(z,ct))==ct,"re-encryption");
    auto bad_pk=pub;
    bad_pk[0]=0xff;
    bad_pk[1]|=15;
    check(!dk::canonical(bad_pk),"noncanonical public key");
    try { (void)dk::encrypt(bad_pk,address,m); }
    catch(const std::invalid_argument&) { return; }
    throw std::runtime_error("accepted noncanonical public key");
}

void addresses() {
    dk::Key z{},error{},wrong{},m{};
    z.front()=42;error.front()=13;wrong.front()=91;
    dk::D address{};
    const auto first=dk::public_key(z,error,address);
    for(uint8_t i=1;i<=24;++i) {
        address[0]=i;
        m[4]=i;
        const auto pub=dk::public_key(z,error,address);
        check(pub!=first && dk::canonical(pub),"diversified address");
        auto ct=dk::encrypt(pub,address,m);
        check(dk::decrypt(z,ct)==m,"shared scanning secret");
        check(dk::decrypt(wrong,ct)!=m,"wrong scanning secret");
        check(dk::public_key(z,wrong,address)!=pub,"independent error root");
        auto other=address;other[7]^=128;
        check(dk::encrypt(pub,other,m)!=ct,"diversifier binding");
        ct[222]^=2;
        check(dk::encrypt(pub,address,dk::decrypt(z,ct))!=ct,"modified ciphertext re-encryption");
    }
}
}
int main() try {
    vectors();
    addresses();
    std::cout<<"PASS diversified Kyber reference vectors, cross-address decryption and rejection controls\n";
} catch(const std::exception& e) { std::cerr<<e.what()<<'\n';return 1; }
