// Cross-check the optimized size fixture against ordinary dense BLOOM folds.
// Both use the same externally supplied digest so the Fiat-Shamir challenges,
// every folded witness, and the entire serialized proof can be compared.
#include <bloom/lrs.h>
#include <algorithm>
#include <iostream>
#include <stdexcept>

namespace {
void require(bool good, const char* message) {
    if (!good) throw std::runtime_error(message);
}

void compare(unsigned depth) {
    using namespace bloom;
    auto params=make_params(1,depth,true);
    const auto pp=setup(params,Seed{1});
    Ring base{params.n*D,{}};
    const auto owned=keygen(pp,Seed{2});
    for (size_t r=0;r<D;++r) {
        const auto key=r==37 ? owned : keygen(pp,Seed{uint8_t(r+3)});
        base.coeffs.insert(base.coeffs.end(),key.pk.begin(),key.pk.end());
    }
    const auto old_digest=ring_digest(base);
    auto periodic=base;
    repeat_ring_for_size_bench(periodic,depth);
    const auto digest=ring_digest(periodic);
    auto damaged=periodic;
    damaged.coeffs.at(0)^=1;
    require(digest!=ring_digest(damaged),"mutated coefficient retained digest");
    require((digest==old_digest)==(depth==0),"incorrect digest domain");
    Ring dense{base.nd,{}};
    dense.coeffs.reserve(params.N()*dense.nd);
    while (dense.coeffs.size()<params.N()*dense.nd)
        dense.coeffs.insert(dense.coeffs.end(),base.coeffs.begin(),base.coeffs.end());
    const std::vector<uint8_t> message{1,2,3,4};
    const size_t last_occurrence=params.N()-D+37;
    const auto a=sign(pp,dense,digest,last_occurrence,owned.sk,message,Seed{79});
    const auto b=sign(pp,periodic,digest,last_occurrence,owned.sk,message,Seed{79});
    require(a.proof==b.proof && a.tag==b.tag,"dense and periodic proof bytes differ");
    require(verify(pp,dense,digest,message,b) && verify(pp,periodic,digest,message,a),
            "dense/periodic cross-verification");
    auto corrupt=b;
    corrupt.proof.back()^=2;
    require(!verify(pp,periodic,digest,message,corrupt),"changed proof accepted");
    std::cout<<"depth="<<depth<<" physical_columns="<<base.size()
             <<" logical_columns="<<params.N()<<" dense_and_periodic_proofs_identical=1\n";
}
}
int main() try {
    for (auto depth : {0u,1u,2u}) compare(depth);
} catch (const std::exception& e) {
    std::cerr<<e.what()<<'\n';
    return 1;
}
