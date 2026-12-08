#pragma once
#include "shielded_member_v6.hpp"
#include <filesystem>
#include <functional>

namespace sparkpq::shielded::v6::transfer {
using native_bloom::Bytes;
using native_bloom::Coeffs;
using native_bloom::OfflineSuite;
using native_bloom::Seed;
using sparkpq::shielded::v6::FundedCoin;
using native_bloom::threshold::AuthKeys;
using values::Commitment;
using values::Opening;

struct Context { Seed chain{}, previous_root{}, prevout_id{}; };
struct Transfer {
    uint64_t fee{};
    std::array<FundedCoin,4> outputs;
    std::array<Coeffs,3> nullifiers;
    std::array<Commitment,3> refreshed;
    AuthKeys auth_keys;
    std::array<Bytes,3> members;
    Seed common{};
    std::array<Bytes,3> responses;  // Value proof, device 1 opening, device 2 opening.
};
constexpr size_t wire_limit=1024*1024;
Bytes encode(const Transfer&);
Transfer decode(const Bytes&);

using Witnesses=std::array<member::Witness,3>;
using OutputOpenings=std::array<Opening,4>;
struct Devices {
    std::filesystem::path executable;
    std::array<std::filesystem::path,2> directories;
    std::array<Seed,2> auth_masks;
};
struct Stats { unsigned joint_attempts{}; double membership_ms{}, joint_ms{}; };
Seed intent(const Context&,size_t note_count,const Seed& ordered_header_digest,const Transfer&);
Stats prove(const OfflineSuite&,const Context&,const std::vector<FundedCoin>& ledger,Transfer&,
            const Witnesses&,const OutputOpenings&,const Devices&);
bool verify(const OfflineSuite&,const Context&,const std::vector<FundedCoin>& ledger,const Transfer&);

// The operator approves the full tx intent (before the proof bytes are generated).
// The executable passed to prove must dispatch "s6-device-worker CHAIN_HEX DEVICE_DIR".
void approve_device(const std::filesystem::path& directory,const Seed& intent);
void run_device(const Seed& chain,const std::filesystem::path& directory);

// For a synthetic benchmark, the harness supplies a ring constructed from its
// complete population, independently authenticated digest, and true coin count.
// Node verification always constructs these from the on-chain ledger above.
using RingFor=std::function<bloom::Ring(const Commitment&,const AuthKeys&)>;
Stats prove_benchmark(const OfflineSuite&,const Context&,const std::vector<FundedCoin>& real_notes,
                      size_t count,const Seed& headers,const RingFor&,Transfer&,
                      const Witnesses&,const OutputOpenings&,const Devices&);
bool verify_benchmark(const OfflineSuite&,const Context&,size_t count,const Seed& headers,const RingFor&,
                      const Transfer&);
}
