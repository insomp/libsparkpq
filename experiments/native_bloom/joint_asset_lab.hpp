#pragma once
#include <array>
#include <cstdint>
#include <cstddef>
#include <vector>

namespace sparkpq::joint_lab {
using Bytes = std::vector<std::uint8_t>;
constexpr std::size_t statement_bytes = 4 + 32 + 8 + 4 * 128 + 3 * 256;
constexpr std::size_t three_asset_statement_bytes = 4 + 32 + 8 + 7 * 128 + 3 * 256;
constexpr std::size_t proof_limit = 262144;
struct Fixture {
    Bytes statement;
    Bytes proof;
    unsigned attempts;
};
// Throwaway laboratory fixture. The two selected signing secrets are held by
// this one process. There is no distributed signing, wallet or ledger action.
Fixture make_fixture(unsigned variant = 0, unsigned version = 2);
// Test-only transparent ledger bridge. Each amount/type is supplied by the
// external ledger in input-then-output order. The sidecar holds ONLY the
// packed randomness opening each note. It intentionally removes confidentiality.
enum class RegtestAsset : std::uint8_t { firo, usdc, usdt };
struct LedgerAmount {
    RegtestAsset asset;
    std::uint64_t amount;
};
using FundedContext = std::array<std::uint8_t,32>;
using FundedAmounts = std::array<LedgerAmount,7>;
constexpr std::size_t disclosed_blind_bytes = 4 + 7 * 24 * 64 / 8;
struct DisclosedFixture {
    Fixture fixture;
    Bytes public_blinds;
};
FundedContext fresh_test_policy_seed();
FundedContext funded3_policy_fingerprint(const FundedContext& private_seed);
FundedContext funded3_roster_fingerprint(const Bytes& statement);
DisclosedFixture make_disclosed_funded3(const FundedContext& context,
                                       const FundedContext* private_policy_seed=nullptr);
bool verify_disclosed_funded3(const FundedContext& context, const Bytes& statement,
                            const Bytes& proof, const Bytes& public_blinds,
                            const FundedAmounts& ledger, const FundedContext* expected_roster=nullptr);

void check_negative_controls();
void check_three_asset_negative_controls();
bool verify(const Bytes& statement, const Bytes& proof);
}
