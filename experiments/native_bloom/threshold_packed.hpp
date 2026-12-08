#pragma once
#include "threshold_member.hpp"
#include <utility>

namespace sparkpq::native_bloom::threshold::packed {
// Incompatible experimental membership suite. The host must admit only notes
// minted in this suite. One funded note must never span two nullifier domains.
inline constexpr size_t rows = 9;
inline constexpr size_t rank = 8;
bloom::PolyVec binary_factors(const Coin&);
bloom::Poly evaluate_tag(const bloom::PolyVec&,const bloom::SecretKey&);
Coeffs tag(const OfflineSuite&, const Coin&, const bloom::SecretKey&);
Bytes transcript(const AuthKeys&, const Bytes& message);
bloom::PublicParams parameters(const OfflineSuite&, const Coeffs& public_tag, unsigned k = 0,
                               bool optimized = false);
bloom::Ring ring(const OfflineSuite&, const std::vector<FundedCoin>&, const Input&, const AuthKeys&);
std::pair<size_t,bloom::SecretKey> witness(const OfflineSuite&, const std::vector<FundedCoin>&,
                  const SpendWitness&, const Input&, const AuthKeys&, const MaskWitness&, bool optimized = false);
Bytes sign_member(const OfflineSuite&, const std::vector<FundedCoin>&, const SpendWitness&,
                  const Input&, const AuthKeys&, const MaskWitness&, const Bytes&, const Seed&,
                  unsigned benchmark_depth = 0, bool synthetic = false, bool optimized = false);
bool verify_member(const OfflineSuite&, const std::vector<FundedCoin>&, const Input&,
                   const AuthKeys&, const Bytes&, unsigned benchmark_depth = 0, bool synthetic = false,
                   bool optimized = false);
} // namespace sparkpq::native_bloom::threshold::packed
