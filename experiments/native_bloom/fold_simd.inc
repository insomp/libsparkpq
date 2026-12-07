// Build-local insertion into the arithmetic implementation's anonymous namespace.
// Exact integer arithmetic: for each byte half, abs(sum) <= 256*32768*255 < INT32_MAX.
// Every SIMD lane and horizontal partial sum obeys the same absolute bound.
// The last 64 coefficients are skipped ONLY when actually zero.
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define SPARKPQ_X86_FOLD 1
__attribute__((target("avx2")))
void dots_avx2(const int16_t* ph, std::size_t rows, std::size_t len,
               const uint16_t* col, uint16_t* out, std::size_t stride) {
    std::size_t used=len;
    if(len==256) {
        __m256i z=_mm256_setzero_si256();
        for(std::size_t j=192;j<256;j+=16)
            z=_mm256_or_si256(z,_mm256_loadu_si256(reinterpret_cast<const __m256i*>(col+j)));
        if(_mm256_testz_si256(z,z)) used=192;
    }
    __m256i lo[16],hi[16];
    const auto mask=_mm256_set1_epi16(255);
    for(std::size_t j=0;j<used;j+=16){
        auto x=_mm256_loadu_si256(reinterpret_cast<const __m256i*>(col+j));
        lo[j/16]=_mm256_and_si256(x,mask); hi[j/16]=_mm256_srli_epi16(x,8);
    }
    for(std::size_t i=0;i<rows;++i){
        auto a=_mm256_setzero_si256(),b=a;
        for(std::size_t j=0;j<used;j+=16){
            auto f=_mm256_loadu_si256(reinterpret_cast<const __m256i*>(ph+i*len+j));
            a=_mm256_add_epi32(a,_mm256_madd_epi16(f,lo[j/16]));
            b=_mm256_add_epi32(b,_mm256_madd_epi16(f,hi[j/16]));
        }
        alignas(32) int32_t aa[8],bb[8];
        _mm256_store_si256(reinterpret_cast<__m256i*>(aa),a);
        _mm256_store_si256(reinterpret_cast<__m256i*>(bb),b);
        int64_t sa=0,sb=0;for(unsigned j=0;j<8;++j){sa+=aa[j];sb+=bb[j];}
        auto v=(sa+256*sb)%int64_t(P);out[i*stride]=uint16_t(v<0?v+P:v);
    }
}
__attribute__((target("avx512f,avx512bw")))
void dots_avx512(const int16_t* ph, std::size_t rows, std::size_t len,
                 const uint16_t* col, uint16_t* out, std::size_t stride) {
    std::size_t used=len;
    if(len==256){
        auto z=_mm512_or_si512(_mm512_loadu_si512(col+192),_mm512_loadu_si512(col+224));
        if(!_mm512_test_epi64_mask(z,z))used=192;
    }
    __m512i lo[8],hi[8]; const auto mask=_mm512_set1_epi16(255);
    for(std::size_t j=0;j<used;j+=32){
        auto x=_mm512_loadu_si512(col+j);
        lo[j/32]=_mm512_and_si512(x,mask);hi[j/32]=_mm512_srli_epi16(x,8);
    }
    for(std::size_t i=0;i<rows;++i){
        auto a=_mm512_setzero_si512(),b=a;
        for(std::size_t j=0;j<used;j+=32){
            auto f=_mm512_loadu_si512(ph+i*len+j);
            a=_mm512_add_epi32(a,_mm512_madd_epi16(f,lo[j/32]));
            b=_mm512_add_epi32(b,_mm512_madd_epi16(f,hi[j/32]));
        }
        const int64_t sa=_mm512_reduce_add_epi32(a),sb=_mm512_reduce_add_epi32(b);
        auto v=(sa+256*sb)%int64_t(P);out[i*stride]=uint16_t(v<0?v+P:v);
    }
}
#endif
using DotKernel=void(*)(const int16_t*,std::size_t,std::size_t,const uint16_t*,uint16_t*,std::size_t);
DotKernel fast_dots=nullptr;
const char* fold_backend_name="reference";
thread_local uint64_t fold_elapsed_ns=0;
void dots_dispatch(const int16_t* ph,std::size_t rows,std::size_t len,const uint16_t* col,uint16_t* out,std::size_t stride){
    if(fast_dots&&len>=64&&len<=256&&len%32==0){fast_dots(ph,rows,len,col,out,stride);return;}
    dots(ph,rows,len,col,out,stride);
}
