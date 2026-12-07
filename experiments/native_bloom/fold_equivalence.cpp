#include <bloom/arith.h>
#include <iostream>
#include <stdexcept>
#include <vector>
using namespace bloom;
void check(bool b){if(!b)throw std::runtime_error("fold mismatch");}
int main(){try{
    uint64_t x=42;auto rnd=[&](){x^=x<<13;x^=x>>7;x^=x<<17;return uint16_t(x%P);};
    unsigned tests=0;
    for(size_t len:{64,96,128,192,256})for(unsigned pattern=0;pattern<8;++pattern){
        const size_t count=64;std::vector<uint16_t> phi(8*len),cols(count*len);
        for(auto& v:phi)v=pattern==0?P/2:pattern==1?P/2+1:rnd();
        for(auto& v:cols)v=pattern<2?P-1:rnd();
        if(pattern==2&&len==256)for(size_t i=0;i<count;++i)for(size_t j=192;j<len;++j)cols[i*len+j]=0;
        if(pattern==3&&len==256){for(size_t i=0;i<count;++i)for(size_t j=192;j<len;++j)cols[i*len+j]=0;cols[len-1]=P-1;}
        set_fold_backend("reference");set_fold_threads(1);
        auto a=fold(phi,8,cols,len),b=fold_step(phi,cols,len);
        // Independently check reference against exact signed 64-bit arithmetic.
        for(size_t i=0;i<8;++i)for(size_t c=0;c<count;++c){
            int64_t s=0;for(size_t j=0;j<len;++j)s+=int64_t(phi[i*len+j])*cols[c*len+j];
            check(a[i*count+c]==s%P);
            check(b[(c%(count/8))*64+i*8+c/(count/8)]==s%P);
        }
        for(const char* backend:{"auto","avx2","avx512"}){
            if(!set_fold_backend(backend))continue;
            for(unsigned t:{1u,4u}){set_fold_threads(t);check(a==fold(phi,8,cols,len));check(b==fold_step(phi,cols,len));++tests;}
        }
    }
    // Exercise genuinely parallel path with >512 fold output columns.
    std::vector<uint16_t> p(8*256),c(8192*256);for(auto& v:p)v=rnd();for(auto& v:c)v=rnd();
    set_fold_backend("reference");set_fold_threads(1);auto b=fold_step(p,c,256);
    for(const char* backend:{"auto","avx2","avx512"})if(set_fold_backend(backend)){
        set_fold_threads(4);check(b==fold_step(p,c,256));++tests;}
    std::cout<<"fold equivalence cases passed: "<<tests<<"\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
