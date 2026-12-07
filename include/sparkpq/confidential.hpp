#pragma once
#include <sparkpq/protocol.hpp>
#include <map>
#include <set>
#include <variant>

namespace sparkpq::confidential {
using Amount = std::uint64_t;
// No amount field: commitment and encrypted note are opaque to consensus.
struct Coin { Bytes key, commitment, note; };
struct Payment { Amount amount{}; Bytes script; };
struct MintPQ { Id funding{}; Amount fee{}; std::vector<Coin> coins; Bytes value_proof; };
struct SpendPQ {
    Id anchor{}; Amount fee{}; std::vector<Signature> inputs;
    std::vector<Coin> coins; std::vector<Payment> exits; Bytes value_proof;
    std::vector<Bytes> selectors; // one canonical commitment per ordered input
};
using Operation = std::variant<MintPQ,SpendPQ>;
struct Block { Id id{}, parent{}; std::uint64_t height{}; std::vector<Operation> operations; };
enum class Network { Regtest, Testnet, Mainnet };
struct Config {
    Id chain{}, value_suite{}; Profile profile{}; Amount max_money{};
    std::size_t commitment_bytes{}, max_note_bytes{4096}, max_value_proof_bytes{65536};
    std::uint64_t activation_height{1}; Network network{Network::Mainnet};
    bool research_regtest_opt_in{false};
    std::size_t selector_bytes{}; // pinned by the composed suite
};
enum class Result { Ok, Disabled, BadTip, Invalid, Funding, Balance, DuplicateKey,
                    DuplicateTag, InvalidProof, ResourceLimit, BackendError };
// Exact BLOOM extension required: the SAME membership witness opens the
// public selector commitment. Plain ProofBackend is intentionally insufficient.
// A message signature over D alone does NOT prove this relation. The extended
// proof must enforce one-hot selector equality and use the pinned value suite.
class LinkedBloomBackend : public ProofBackend {
public:
    virtual bool supports_linkage(const Config&) const = 0;
    virtual bool valid_selector(const Config&, ByteView selector) const = 0;
    virtual bool verify_linked(const Config&, const Statement&, ByteView selector,
                               ByteView proof) const = 0;
};
// REQUIRED independent reviewed PQ amount-proof provider, NOT an alternate LRS.
// All output commitments must bind canonical keys and bounded positive values.
// Mint proves sum(outputs) == authenticated funding - fee, as integers.
// Spend proves for EACH verified tag that the SAME hidden ring member/witness
// authorized by BLOOM opens its committed value; inputs sum to outputs+exits+fee.
// A proof about an unrelated ring member, or an unlinked balance proof, is INVALID.
// The exact shared-witness binding construction is NOT supplied in this library.
class ValueVerifier {
public:
    virtual ~ValueVerifier() = default;
    virtual bool supports(const Config&) const = 0;
    virtual bool verify_mint(const Config&, const MintPQ&, Amount funding, ByteView message) const = 0;
    virtual bool verify_spend(const Config&, const SpendPQ&, const std::vector<Coin>& parent_ring,
                              const std::vector<VerifiedTag>&, ByteView message) const = 0;
};
class Pool final {
public:
    Pool(Config, Id genesis, std::map<Id,Amount> funding_fixture,
         std::shared_ptr<const LinkedBloomBackend> bloom = {},
         std::shared_ptr<const ValueVerifier> values = {});
    Result connect(const Block&);
    Result disconnect(const Id&);
    std::optional<Bytes> message(const MintPQ&) const;
    std::optional<Bytes> message(const SpendPQ&) const;
    Bytes ring_keys() const;
    Amount outstanding() const noexcept {return state_.outstanding;}
    Amount released() const noexcept {return state_.released;}
    std::size_t coin_count() const noexcept {return state_.coins.size();}
    bool spent(ByteView tag) const;
    bool funding_available(const Id& id) const {return state_.funding.contains(id);}
    const Id& tip() const noexcept {return state_.tip;}
    std::uint64_t height() const noexcept {return state_.height;}
private:
    struct State {
        Id tip{}; std::uint64_t height{}; Amount outstanding{},released{};
        std::map<Id,Amount> funding; std::vector<Coin> coins;
        std::set<Bytes> keys,tags;
    };
    Config config_; std::shared_ptr<const LinkedBloomBackend> bloom_;
    std::shared_ptr<const ValueVerifier> values_; Engine engine_;
    State state_; std::vector<State> undo_;
    bool add(Amount&,Amount) const noexcept;
    bool coin_shape(const Coin&) const;
    Result add_coins(State&,const std::vector<Coin>&) const;
    Result mint(State&,const MintPQ&) const;
    Result spend(State&,const SpendPQ&) const;
};
} // namespace sparkpq::confidential
