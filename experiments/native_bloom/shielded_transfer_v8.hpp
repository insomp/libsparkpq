#pragma once

#include "shielded_transfer_v6.hpp"

namespace sparkpq::shielded::v8::transfer {

using native_bloom::threshold::AuthKeys;
using native_bloom::Bytes;
using native_bloom::Coeffs;
using native_bloom::OfflineSuite;
using native_bloom::Seed;
using v6::FundedCoin;
using v6::values::Commitment;
using v6::transfer::Context;
using v6::transfer::Devices;
using OutputOpenings = std::array<v6::values::Opening, 2>;
using v6::transfer::RingFor;
using Witnesses = std::array<v6::member::Witness, 1>;

struct Transfer {
    uint8_t fee_asset{};
    uint64_t fee{};
    std::array<FundedCoin, 2> outputs;
    std::array<Coeffs, 1> nullifiers;
    std::array<Commitment, 1> refreshed;
    AuthKeys auth_keys;
    Bytes membership;
    Seed common{};
    std::array<Bytes, 3> responses;  // Typed balance, first signer, second signer.
};
struct Stats {
    unsigned joint_attempts{};
    double joint_ms{};
};

inline constexpr size_t wire_limit = v6::transfer::wire_limit;
Bytes encode(const Transfer&);
Transfer decode(const Bytes&);
Seed intent(const Context&, size_t count, const Seed& header_digest, const Transfer&);
void approve_device(const std::filesystem::path& directory, const Seed& intent);
void run_device(const Seed& chain, const std::filesystem::path& directory);
Stats prove(const OfflineSuite&, const Context&, const std::vector<FundedCoin>& ledger,
            Transfer&, const Witnesses&, const OutputOpenings&, const Devices&);
bool verify(const OfflineSuite&, const Context&, const std::vector<FundedCoin>& ledger, const Transfer&);
Stats prove_benchmark(const OfflineSuite&, const Context&, const std::vector<FundedCoin>& real_notes,
                      size_t count, const Seed& header_digest, const RingFor&, Transfer&,
                      const Witnesses&, const OutputOpenings&, const Devices&);
bool verify_benchmark(const OfflineSuite&, const Context&, size_t count, const Seed& header_digest,
                      const RingFor&, const Transfer&);
} // namespace sparkpq::shielded::v8::transfer
