#include <bloom/lrs.h>
#include <bloom/shake.h>
#include <algorithm>
#include <chrono>
#include <iostream>
#include <stdexcept>

namespace {
using namespace bloom;
using Clock=std::chrono::steady_clock;
void check(bool ok,const char* reason) {
    if(!ok) throw std::runtime_error(reason);
}

// Independent column decoder for the synthetic tag inputs; uses the
// element-at-a-time API used by the funded suite's rank-8 tag implementation.
void check_packed_row(const Ring& dense,size_t note) {
    const auto* c=dense.coeffs.data()+note*dense.nd;
    std::vector<uint8_t> input={'S','P','Q','-','P','A','C','K','E','D','-','B','I','N','A','R','Y',1,8};
    for(size_t j=0;j<3*D;++j) {input.push_back(uint8_t(c[j]));input.push_back(uint8_t(c[j]>>8));}
    Shake128 shake(input);
    std::array<unsigned,D> packed{};
    for(size_t lane=0;lane<8;++lane) for(size_t j=0;j<D;++j) packed[j]|=shake.uniform_mod(2)<<lane;
    check(std::equal(packed.begin(),packed.end(),c+4*D),"synthetic packed row disagrees with canonical SHAKE");
}

void test(unsigned k) {
    auto params=make_params(1,k,true);params.n=9;
    const auto pp=setup(params,Seed{1});
    const auto owner=keygen(pp,Seed{33});
    Ring ring{9*D,{}};
    for(size_t i=0;i<D;++i) {
        const auto key=i==11 ? owner : keygen(pp,Seed{uint8_t(i+67)});
        ring.coeffs.insert(ring.coeffs.end(),key.pk.begin(),key.pk.end());
    }
    const auto original=ring.coeffs;
    // Compare the old serial recursive folds to the bounded per-ring schedule.
    auto serial=ring;
    const auto a=Clock::now();
    distinct_note_ring_for_size_bench(ring,k,2);
    const auto b=Clock::now();
    {
        DistinctBenchWorkerScope budget(1);
        distinct_note_ring_for_size_bench(serial,k,2);
    }
    const auto digest=ring_digest(ring);
    const auto notes=ring.size()/8;
    const size_t index=5*notes+1;
    const auto sig=sign(pp,ring,digest,index,owner.sk,{},Seed{18});
    const auto c=Clock::now();
    check(verify(pp,ring,digest,{},sig),"public verification failed");
    const auto d=Clock::now();
    check(serial.distinct_recursive_workers==1 && ring.distinct_recursive_workers==4,
          "per-ring recursion worker settings");
    const auto serial_sig=sign(pp,serial,ring_digest(serial),index,owner.sk,{},Seed{18});
    check(serial_sig.proof==sig.proof && serial_sig.tag==sig.tag &&
          verify(pp,serial,digest,{},sig),"serial/parallel proof or verification mismatch");
    if(k<=2){
        auto dense=materialize_distinct_size_bench(ring);
        for(size_t i=0;i<2;++i) for(size_t band=0;band<8;++band){
            const auto offset=(band*notes+i)*ring.nd;
            check(std::equal(dense.coeffs.begin()+offset,dense.coeffs.begin()+offset+ring.nd,
                             original.begin()+(6*i+band%6)*ring.nd),"funded role pair remap");
        }
        for (auto pos : {size_t{2},size_t{42},notes-1}) check_packed_row(dense,pos);
        const auto ref=sign(pp,dense,digest,index,owner.sk,{},Seed{18});
        check(ref.proof==sig.proof && ref.tag==sig.tag,"distinct folded proof differs from dense reference");
        check(verify(pp,dense,digest,{},sig),"dense cross-verification failed");
        ring.coeffs[0]^=1;check(ring_digest(ring)!=digest,"digest ignored changed real column");
    }
    auto ms=[](auto a,auto b){return std::chrono::duration<double,std::milli>(b-a).count();};
    std::cout<<"k="<<k<<" distinct_headers="<<notes<<" logical_columns="<<params.N()
             <<" SHAKE_ms="<<ms(a,b)<<" prove_ms="<<ms(b,c)<<" verify_ms="<<ms(c,d)
             <<" test_suite=backend-conformance\n";
}
}
int main(int argc,char**argv) try {
    if(argc==1){test(1);test(2);test(4);}
    else test(unsigned(std::stoul(argv[1])));
} catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
