#pragma once
#include "engine.hpp"
#include "privacy_relation.hpp"
inline constexpr size_t public_bytes=privacy_relation::public_width;
inline constexpr size_t witness_bytes=privacy_relation::witness_width;
inline void validate_public(std::span<const uint8_t> p) {privacy_relation::validate(p);}
inline std::vector<uint64_t> expected_outputs(std::span<const uint8_t> p) {return privacy_relation::expected(p);}
inline std::vector<Word> circuit(Ops& op,std::span<const Word> witness,std::span<const uint8_t> p) {
    return privacy_relation::Circuit<Ops,Word>(op).run(witness,p);
}
