// LNP22 Appendix A inspired lab construction. New parameters, not an audited scheme.
constexpr unsigned HINT_DROP=6;
constexpr uint32_t HINT_STEP=1u<<HINT_DROP, HINT_GAMMA=10348, HINT_M=(Q-1)/HINT_GAMMA;
static_assert((Q-1)%HINT_GAMMA==0 && HINT_GAMMA%2==0);
uint32_t ta_hi(uint32_t x){return uint32_t((uint64_t(x)+HINT_STEP/2)/HINT_STEP);}
uint32_t w_hi(uint32_t x){return uint32_t(((uint64_t(x)+HINT_GAMMA/2)/HINT_GAMMA)%HINT_M);}
uint32_t ta_expand(uint32_t x){return uint32_t(uint64_t(x)*HINT_STEP%Q);}
uint32_t w_expand(uint32_t x){return x*HINT_GAMMA;}
PolyVec ta_round(PolyVec x){for(auto& p:x)for(auto& c:p)c=ta_hi(c);return x;}
PolyVec w_round(PolyVec x){for(auto& p:x)for(auto& c:p)c=w_hi(c);return x;}
PolyVec ta_lift(PolyVec x){for(auto& p:x)for(auto& c:p)c=ta_expand(c);return x;}
uint64_t ceil_sqrt(uint64_t x){
    uint64_t lo=0,hi=uint64_t(1)<<32;
    while(hi-lo>1){auto m=lo+(hi-lo)/2;if(m<=x/m)lo=m;else hi=m;}
    return lo*lo==x?lo:hi;
}
uint64_t hinted_bound(const Params& p){
    // Triangle bound for full original z2, c*tA_low and w_low.
    // The existing challenge construction ensures operator norm <= 140.
    const uint64_t nd=p.ncm*D, md=p.m2*D;
    const uint64_t base=ceil_sqrt((72ULL*140*140*md*md+24)/25);
    return base+ceil_sqrt(nd)*(140ULL*(HINT_STEP/2)+HINT_GAMMA/2+1);
}
PolyVec hint_residual(const PublicParams& pp,const PolyVec& z1,const PolyVec& z2,
                      const Poly& c,const PolyVec& tAhi){
    auto a=matvec(pp.A1h,pp.prm.ncm,pp.prm.m1,z1.data());
    auto b=matvec(pp.A2h,pp.prm.ncm,pp.prm.m2,z2.data());
    const auto t=ta_lift(tAhi);
    for(size_t i=0;i<a.size();++i)a[i]=poly_sub(poly_add(a[i],b[i]),poly_mul(c,t[i]));
    return a;
}
int64_t hint_delta(uint32_t a,uint32_t b){
    int64_t x=(int64_t(a)-b+HINT_M)%HINT_M;
    if(x>HINT_M/2)x-=HINT_M;return x;
}
bool hint_reconstruct(const Params& p,const PolyVec& residual,const std::vector<int64_t>& hints,
                      const std::vector<int64_t>& z2partial,PolyVec& whi){
    if(hints.size()!=p.ncm*D||z2partial.size()!=(p.m2-p.ncm)*D)return false;
    auto n=norm2(z2partial);whi=residual;
    for(size_t i=0;i<hints.size();++i){
        const int64_t h=hints[i];if(h<-16||h>16)return false;
        auto& x=whi[i/D][i%D];const uint32_t r=residual[i/D][i%D];
        x=uint32_t((int64_t(w_hi(r))+h+HINT_M)%HINT_M);
        const auto d=centered(sub_q(r,w_expand(x)));n+=Exact(d)*d;
    }
    const Exact bound=hinted_bound(p);return n<=bound*bound;
}
