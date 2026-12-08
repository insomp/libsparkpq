#pragma once
#include <cstdint>
#include <cstddef>
#include <vector>

namespace sparkpq::joint_lab {
using Bytes = std::vector<std::uint8_t>;
constexpr std::size_t statement_bytes = 4 + 32 + 8 + 4 * 128 + 3 * 256;
constexpr std::size_t proof_limit = 262144;
struct Fixture {
    Bytes statement;
    Bytes proof;
    unsigned attempts;
};
// Throwaway laboratory fixture. The two selected signing secrets are held by
// this one process. There is no distributed signing, wallet or ledger action.
Fixture make_fixture(unsigned variant = 0, unsigned version = 2);
void check_negative_controls();
bool verify(const Bytes& statement, const Bytes& proof);
}
