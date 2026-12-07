// Reference lossless response codec; inserted inside bloom anonymous namespace.
// Static 12-bit normalized half-Gaussian bucket tables. Table choice is exact
// integer arithmetic on the original width. No change to proof distributions.
constexpr uint32_t ANS_L=1u<<23, ANS_T=4096;
constexpr uint16_t ANS_FREQ[8][65]={
{379,373,363,348,330,308,283,257,231,204,178,153,129,108,89,73,59,47,37,28,22,17,12,9,7,5,4,3,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1},
{339,335,328,317,304,287,269,249,228,206,185,164,144,124,107,91,76,63,52,42,34,27,22,17,13,10,8,6,5,4,3,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1},
{307,304,299,291,280,268,254,238,222,204,187,169,152,135,119,104,90,77,66,56,47,39,32,26,21,17,14,11,9,7,5,4,4,3,2,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1},
{280,278,274,268,260,250,239,227,214,200,185,171,156,142,127,114,101,89,78,68,58,50,42,36,30,25,21,17,14,12,9,8,6,5,4,3,3,2,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1},
{258,256,253,248,242,235,226,216,205,194,182,169,157,145,132,120,109,98,87,77,68,60,52,45,39,33,28,24,20,17,14,12,10,8,7,6,5,4,3,3,2,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1},
{239,238,235,231,226,220,213,205,196,187,177,167,156,146,135,124,114,104,94,85,76,68,61,53,47,41,36,31,27,23,20,17,14,12,10,9,7,6,5,4,4,3,3,2,2,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1},
{223,222,220,216,212,207,202,195,188,180,172,163,154,145,136,126,117,108,99,91,83,75,68,61,54,48,43,38,33,29,25,22,19,16,14,12,10,9,8,6,5,5,4,3,3,3,2,2,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1},
{208,207,206,203,200,196,191,186,180,173,166,159,151,143,135,127,119,111,103,95,88,80,73,67,61,55,49,44,39,35,31,27,24,21,18,16,14,12,10,9,8,7,6,5,4,4,3,3,3,2,2,2,2,2,1,1,1,1,1,1,1,1,1,1,1}
};
void codec_check(bool b){if(!b)throw std::invalid_argument("response codec");}
struct CTable {
    std::array<uint32_t,66> c{};
    explicit CTable(const Params& p,unsigned w,int k){
        auto [a,b]=width2(p,w);unsigned idx=0;
        for(unsigned i=1;i<8;++i)if(a*64>=b*(Exact(1)<<(2*k))*(8+i)*(8+i))idx=i;
        for(unsigned i=0;i<65;++i)c[i+1]=c[i]+ANS_FREQ[idx][i];
        codec_check(c[65]==ANS_T);
    }
};
void codec_finish(BitReader& r){
    codec_check(r.ok&&(r.pos+7)/8==r.in.size());
    while(r.pos%8)codec_check(r.bit()==0);
    codec_check(r.ok);
}
std::size_t prefix_bits(BitReader& br,const Params& p){
    (void)br.polys(p.ncm);(void)br.polys(1+NY);
    (void)br.rice_vec(RP,exact_rice(p,3));(void)br.polys(p.k);(void)br.polys(NG);
    for(std::size_t i=0;i<NG*(D-2);++i)if(br.bits(32)>=Q)br.ok=false;
    (void)br.polys(2);for(unsigned i=0;i<32;++i)(void)br.bits(8);
    codec_check(br.ok);return br.pos;
}
void prefix_copy(BitWriter& bw,const std::vector<uint8_t>& in,std::size_t bits){
    for(std::size_t i=0;i<bits;++i)bw.bit((in[i/8]>>(i%8))&1);
}
void blob_put(BitWriter& bw,const std::vector<uint8_t>& b){
    codec_check(b.size()<=131072);bw.bits(b.size(),32);for(auto x:b)bw.bits(x,8);
}
std::vector<uint8_t> blob_get(BitReader& br){
    auto n=br.bits(32);codec_check(br.ok&&n<=131072&&n*8<=br.in.size()*8-br.pos);
    std::vector<uint8_t> b(n);for(auto& x:b)x=uint8_t(br.bits(8));return b;
}
void ans_put(BitWriter& bw,const Params& p,unsigned w,const std::vector<int64_t>& v){
    const int k=exact_rice(p,w),lo=k-3;codec_check(lo>=0&&k<=24);
    CTable t(p,w,k);BitWriter raw;std::vector<uint8_t> syms,renorm;
    for(auto x:v){
        uint64_t a=uint64_t(x<0?-x:x);codec_check((a>>k)<=48);
        auto q=a>>lo;syms.push_back(uint8_t(std::min<uint64_t>(q,64)));
        if(q>=64)raw.bits(q,9);raw.bits(a,lo);if(a)raw.bit(x<0);
    }
    uint32_t state=ANS_L;
    for(auto it=syms.rbegin();it!=syms.rend();++it){
        uint32_t start=t.c[*it],f=t.c[*it+1]-start;
        uint32_t lim=((ANS_L>>12)<<8)*f;
        while(state>=lim){renorm.push_back(uint8_t(state));state>>=8;}
        state=(state/f<<12)+(state%f)+start;
    }
    std::vector<uint8_t> stream;for(unsigned i=0;i<4;++i)stream.push_back(uint8_t(state>>(8*i)));
    stream.insert(stream.end(),renorm.rbegin(),renorm.rend());
    blob_put(bw,stream);blob_put(bw,raw.out);
}
std::vector<int64_t> ans_get(BitReader& br,const Params& p,unsigned w,std::size_t n){
    const int k=exact_rice(p,w),lo=k-3;codec_check(lo>=0&&k<=24);CTable t(p,w,k);
    auto stream=blob_get(br),rb=blob_get(br);BitReader raw{rb};codec_check(stream.size()>=4);
    uint32_t state=0;for(unsigned i=0;i<4;++i)state|=uint32_t(stream[i])<<(8*i);
    codec_check(state>=ANS_L&&state<(ANS_L<<8));std::size_t pos=4;
    std::vector<int64_t> v;v.reserve(n);
    for(std::size_t i=0;i<n;++i){
        uint32_t slot=state&(ANS_T-1);
        auto sym=unsigned(std::upper_bound(t.c.begin(),t.c.end(),slot)-t.c.begin()-1);
        codec_check(sym<65);uint32_t f=t.c[sym+1]-t.c[sym];
        state=f*(state>>12)+slot-t.c[sym];
        while(state<ANS_L){codec_check(pos<stream.size());state=(state<<8)|stream[pos++];}
        uint64_t q=sym;if(sym==64){q=raw.bits(9);codec_check(q>=64);}
        uint64_t a=(q<<lo)|raw.bits(lo);codec_check(raw.ok&&(a>>k)<=48);
        auto x=int64_t(a);if(a&&raw.bit())x=-x;codec_check(raw.ok);v.push_back(x);
    }
    codec_check(state==ANS_L&&pos==stream.size());codec_finish(raw);return v;
}
struct ParsedResponse{
    std::size_t prefix{},z1bits{},z2bits{};std::vector<int64_t> z1,z2;
};
ParsedResponse parse_response(const Params& p,const std::vector<uint8_t>& proof){
    codec_check(!proof.empty()&&proof.size()<=131072);BitReader r{proof};ParsedResponse a;
    a.prefix=prefix_bits(r,p);a.z1=r.rice_vec(p.m1*D,exact_rice(p,1));a.z1bits=r.pos-a.prefix;
    auto start=r.pos;a.z2=r.rice_vec(p.m2*D,exact_rice(p,2));a.z2bits=r.pos-start;codec_finish(r);return a;
}
