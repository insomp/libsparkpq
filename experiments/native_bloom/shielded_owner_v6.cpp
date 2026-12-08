#include "shielded_owner_v6.hpp"
#include <bloom/shake.h>
#include <optional>
#include <stdexcept>
#include <string_view>

namespace sparkpq::shielded::v6::owner {
namespace {
using namespace bloom;
using native_bloom::Bytes;
PolyVec matrix(const OfflineSuite& suite,std::string_view domain,size_t columns) {
    Bytes input(domain.begin(),domain.end());
    input.insert(input.end(),suite.seed().begin(),suite.seed().end());
    Shake256 xof(input);
    PolyVec result(2*columns);
    for(auto& poly:result) for(auto& a:poly) a=xof.uniform_mod(P);
    return result;
}
template<size_t N>
Coeffs add_image(Coeffs image,const PolyVec& matrix,const std::array<uint8_t,N>& secret) {
    constexpr size_t width=N*8/D;
    if(image.size()!=2*D || matrix.size()!=2*width) throw std::invalid_argument("v6 owner dimensions");
    for(unsigned row=0;row<2;++row) {
        Poly sum{};
        for(size_t j=0;j<width;++j) {
            Poly bit{};
            for(size_t i=0;i<D;++i) bit[i]=(secret[(j*D+i)/8]>>(i%8))&1;
            sum=poly_add(sum,poly_mul(matrix[row*width+j],bit));
        }
        for(size_t i=0;i<D;++i) {
            auto& c=image[row*D+i];
            if(c>=P) throw std::invalid_argument("noncanonical v6 owner image");
            c=uint16_t((c+sum[i]%P)%P);
        }
    }
    return image;
}
}
const Matrices& matrices(const OfflineSuite& suite) {
    static thread_local std::optional<std::pair<bloom::Seed,Matrices>> cache;
    if(!cache || cache->first!=suite.seed()) {
        cache.emplace(suite.seed(),Matrices{
            matrix(suite,"SparkPQ/shielded/v6/As",12),matrix(suite,"SparkPQ/shielded/v6/An",8),
            matrix(suite,"SparkPQ/shielded/v6/Adelta",12),matrix(suite,"SparkPQ/shielded/v6/Ar",16)});
    }
    return cache->second;
}
Coeffs nullifier_key_image(const OfflineSuite& suite,const NullifierKey& nk) {
    return add_image(Coeffs(2*bloom::D),matrices(suite).nullifier,nk);
}
Coeffs master_image(const OfflineSuite& suite,const SpendKey& s,const NullifierKey& nk) {
    return add_image(nullifier_key_image(suite,nk),matrices(suite).spend,s);
}
Coeffs address_image(const OfflineSuite& suite,const Coeffs& master,const Diversifier& delta) {
    return add_image(master,matrices(suite).diversifier,delta);
}
Coeffs note_image(const OfflineSuite& suite,const Coeffs& addr,const values::Blind& r) {
    return add_image(addr,matrices(suite).blind,r);
}
}
