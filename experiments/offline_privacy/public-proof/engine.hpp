#pragma once
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

// Coordinates remain indexed by the original party even when only two views are open.
struct Word { std::array<uint64_t,3> s{}; };
struct Ops {
    enum class Mode { count, simulate, verify };
    Mode mode = Mode::count;
    unsigned first = 0;
    size_t gates = 0;
    std::array<std::vector<uint64_t>,3> tape, nonlinear;

    Word constant(uint64_t v) const { return {{v,0,0}}; }
    Word xor_(Word a, Word b) const {
        for (size_t i=0;i<3;++i) a.s[i]^=b.s[i];
        return a;
    }
    Word not_(Word a) const { a.s[0]=~a.s[0]; return a; }
    Word rotl(Word a,unsigned n) const { for(auto& v:a.s) v=std::rotl(v,int(n));return a; }
    Word shl(Word a,unsigned n) const { for(auto& v:a.s) v=n<64 ? v<<n : 0;return a; }
    Word shr(Word a,unsigned n) const { for(auto& v:a.s) v=n<64 ? v>>n : 0;return a; }
    Word mask(Word a,uint64_t c) const { for(auto& v:a.s) v &= c;return a; }
    Word and_(Word x,Word y) {
        const size_t g=gates++;
        Word z;
        if(mode==Mode::count)return z;
        auto product=[&](unsigned i) {
            const unsigned j=(i+1)%3;
            return (x.s[i]&y.s[i]) ^ (x.s[i]&y.s[j]) ^ (x.s[j]&y.s[i]) ^ tape[i].at(g) ^ tape[j].at(g);
        };
        if(mode==Mode::simulate){
            for(unsigned i=0;i<3;++i){z.s[i]=product(i);nonlinear[i].push_back(z.s[i]);}
        }else{
            const unsigned j=(first+1)%3;
            z.s[first]=product(first);
            if(z.s[first]!=nonlinear[first].at(g))throw std::runtime_error("inconsistent neighboring views");
            z.s[j]=nonlinear[j].at(g);
        }
        return z;
    }
};
