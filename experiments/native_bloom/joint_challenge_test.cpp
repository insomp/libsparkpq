#include "joint_challenge.hpp"
#include <algorithm>
#include <barrier>
#include <future>
#include <iostream>
#include <stdexcept>

namespace {
using namespace bloom;
using Bytes = std::vector<uint8_t>;
using Bodies = std::array<Bytes,3>;

void check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

// Fixed independent test seeds. The wallet driver uses fresh OS randomness.
Seed coins(size_t round, size_t slot) {
    Bytes b{'T','E','S','T',static_cast<uint8_t>(slot),
            static_cast<uint8_t>(round),static_cast<uint8_t>(round >> 8)};
    Seed result{};
    Shake256(b).squeeze(result);
    return result;
}

struct Example {
    PublicParams pp;
    std::array<KeyPair,3> keys;
    std::array<Ring,3> rings;
    std::array<Seed,3> digests;
    explicit Example() : pp(setup(make_params(1,0,true),coins(0,3))) {
        for (size_t i=0; i<3; ++i) {
            keys[i]=keygen(pp,coins(0,i));
            rings[i].nd=keys[i].pk.size();
            for (size_t member=0; member<pp.prm.N(); ++member)
                rings[i].coeffs.insert(rings[i].coeffs.end(),keys[i].pk.begin(),keys[i].pk.end());
            digests[i]=ring_digest(rings[i]);
        }
    }
};

struct Output {
    Bodies bodies;
    Seed shared;
    std::array<std::vector<uint16_t>,3> tags;
    size_t round;
};

Output prove(const Example& ex, const Seed& intent, size_t start) {
    const Bytes msg(intent.begin(),intent.end());
    for (size_t round=start; round<start+512; ++round) {
        std::barrier exchange(3);
        joint::Precommits commits{};
        std::array<std::future<Signature>,3> provers;
        for (size_t slot=0; slot<3; ++slot) {
            provers[slot]=std::async(std::launch::async, [&,slot] {
                return joint::prove_part(slot,intent,[&](const Seed& local) {
                    commits[slot]=local;
                    exchange.arrive_and_wait();
                    return commits;
                }, [&] {
                    return sign(ex.pp,ex.rings[slot],ex.digests[slot],0,ex.keys[slot].sk,msg,coins(round,slot));
                });
            });
        }
        Output out{};
        bool retry=false;
        for (size_t slot=0; slot<3; ++slot) {
            try {
                auto sig=provers[slot].get();
                out.bodies[slot]=std::move(sig.proof);
                out.tags[slot]=std::move(sig.tag);
            } catch (const joint::Retry&) { retry=true; }
        }
        if (!retry) {
            out.shared=joint::challenge(intent,commits);
            out.round=round;
            return out;
        }
    }
    throw std::runtime_error("all joint rounds rejected");
}

bool verify_example(const Example& ex, const Output& out, const Seed& intent) {
    const Bytes msg(intent.begin(),intent.end());
    return joint::verify(intent,out.shared,[&](size_t i) {
        return verify(ex.pp,ex.rings[i],ex.digests[i],msg,{out.tags[i],out.bodies[i]});
    });
}
}

int main() try {
    Example ex;
    const auto intent=coins(0,4);
    auto a=prove(ex,intent,1);
    auto b=prove(ex,intent,a.round+1);
    check(verify_example(ex,a,intent) && verify_example(ex,b,intent),"joint transcript rejected");
    const Bytes msg(intent.begin(),intent.end());
    check(!verify(ex.pp,ex.rings[0],ex.digests[0],msg,{a.tags[0],a.bodies[0]}),"component verified standalone");
    auto bad=a; bad.shared[0]^=1;
    check(!verify_example(ex,bad,intent),"altered challenge accepted");
    check(!verify_example(ex,a,coins(0,5)),"changed statement accepted");
    bad=a; bad.bodies[1]=b.bodies[1];
    check(!verify_example(ex,bad,intent),"spliced proof accepted");
    bad=a; std::swap(bad.bodies[1],bad.bodies[2]);
    check(!verify_example(ex,bad,intent),"reordered components accepted");
    check(!joint::verify(intent,a.shared,[](size_t){ return true; }),"missing verifier accepted");
    std::cout<<"PASS shared-challenge positive=2 negative=6 rounds="<<a.round<<","<<b.round-a.round<<"\n";
} catch (const std::exception& e) { std::cerr<<e.what()<<"\n"; return 1; }
