#pragma once
#include <sparkpq/protocol.hpp>
#include <map>
#include <set>
#include <string_view>

namespace sparkpq::research {
// Research-only. No Firo wire, wallet, migration or consensus compatibility.
struct Limits {
    std::size_t inputs{16}, outputs{16}, field_bytes{4096}, ring_bytes{1U<<20};
    std::size_t block_transactions{64}, block_ring_bytes{8U<<20}, history{128};
    std::size_t total_tags{65536};
};
struct Input { Id anchor{}; Signature signature; };
struct Spend {
    std::uint32_t version{1};
    std::uint64_t fee{};
    std::vector<Input> inputs;
    std::vector<Bytes> outputs; // opaque commitments, ciphertexts, etc.
    Bytes balance_proof; // excludes the LRS transcript; must bind same coins
};
struct Block { Id id{}, parent{}; std::uint64_t height{}; std::vector<Spend> spends; };
// Resolver must authenticate canonical chain anchor and ordered keys.
// Immutable, shared lifetime prevents borrowed view invalidation.
class CoverSets {
public:
    virtual ~CoverSets() = default;
    virtual std::shared_ptr<const Bytes> resolve(const Id& anchor, std::uint64_t height) const = 0;
};
// Must verify ALL input-value/membership linkage, output validity, ranges,
// fee/balance, recipient payload binding, and other monetary rules. No default.
// A mere independent balance proof is insufficient: same-witness linkage is required.
class MonetaryVerifier {
public:
    virtual ~MonetaryVerifier() = default;
    virtual bool verify(const Spend&, ByteView canonical_message,
                        const std::vector<VerifiedTag>&, std::uint64_t height) const = 0;
};
enum class Network { Regtest, Testnet, Mainnet };
enum class Result { Ok, Disabled, Invalid, MissingCoverSet, ResourceLimit, InvalidProof,
                    DuplicateTag, BadTip, BackendError };
struct Gate {
    Network network{Network::Mainnet};
    bool explicitly_enable_research{false};
    std::uint64_t height{0};
    bool permits(std::uint64_t h) const noexcept;
};
// Canonical research message, excludes signature/proof bytes, includes all tags.
// Both signing and verification must use the same complete set of tags first.
std::optional<Bytes> message(const Spend&, const Engine&, const Limits&);
// Single-threaded in-memory laboratory only. Callers cannot supply accepted tags.
// Fixed Engine/profile for ledger lifetime; no cross-version migration is allowed.
class Ledger final {
public:
    Ledger(Engine, Gate, Limits, std::shared_ptr<const CoverSets>,
           std::shared_ptr<const MonetaryVerifier>, Id genesis);
    Result connect(const Block&);
    Result disconnect(const Id& tip);
    bool spent(ByteView tag) const;
    const Id& tip() const noexcept { return tip_; }
    std::uint64_t height() const noexcept { return height_; }
private:
    struct Undo { Id previous{}; std::vector<Bytes> tags; };
    Engine engine_; Gate gate_; Limits limits_;
    std::shared_ptr<const CoverSets> covers_;
    std::shared_ptr<const MonetaryVerifier> monetary_;
    Id tip_; std::uint64_t height_{};
    std::set<Bytes> tags_;
    std::vector<Undo> history_;
};
}
