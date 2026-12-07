#pragma once
#include <bloom/lrs.h>
#include <array>
#include <cstdint>
#include <vector>
// Research reference only. No production proof or security claims.
namespace hn {
using Bytes=std::vector<uint8_t>;
using Seed=bloom::Seed;
constexpr size_t KeyBits=56*64, BlindBits=40*64, Inputs=KeyBits+BlindBits;
constexpr size_t Rows=2, ComSize=Rows*64, HashBits=384, Outputs=Inputs+ComSize+HashBits;
constexpr unsigned Reps=219; // (2/3)^219 classical interactive soundness benchmark, not QROM certification
using Matrix=bloom::PolyVec;
struct Public {Matrix matrix;std::vector<uint16_t> commitment;std::array<uint8_t,48> nullifier{};Bytes context;};
std::array<uint8_t,48> nullifier(const std::vector<uint8_t>&);
std::vector<uint16_t> commitment(const Matrix&,const std::vector<uint8_t>&);
Bytes prove(const Public&,const std::vector<uint8_t>&);
bool verify(const Public&,const Bytes&);
}
