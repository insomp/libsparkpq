#pragma once
#include <sparkpq/protocol.hpp>
#include <map>
#include <set>
#include <variant>
#include <string_view>

namespace sparkpq::pqpool {
// Laboratory denomination pool. No consensus, P2P, wallet or production use.
using Amount=std::uint64_t;
struct Coin { Amount denomination{}; Bytes key; };
struct Payment { Amount amount{}; Bytes script; };
struct MintPQ { Id funding{}; Amount fee{}; std::vector<Coin> coins; };
struct Input { Amount denomination{}; Signature signature; };
struct SpendPQ {
    Id anchor{}; Amount fee{};
    std::vector<Input> inputs;
    std::vector<Coin> coins; // fresh PQ outputs (TransferPQ)
    std::vector<Payment> exits; // transparent outputs (RedeemPQ)
};
using Operation=std::variant<MintPQ,SpendPQ>;
struct Block { Id id{},parent{}; std::uint64_t height{}; std::vector<Operation> operations; };
enum class Network { Regtest, Testnet, Mainnet };
struct Config {
    Id chain{}; Profile profile{}; std::set<Amount> denominations;
    Amount max_money{}; std::uint64_t activation_height{1};
    Network network{Network::Mainnet};
    bool research_regtest_opt_in{false};
};
enum class Result { Ok, Disabled, BadTip, Invalid, Funding, Balance, DuplicateKey,
                    DuplicateTag, InvalidProof, ResourceLimit, BackendError };
// The intended provider is the exact Firo BLOOM LRS. No implementation is
// shipped; the interface cannot certify the identity/security of a provider.
// Only local test binaries may inject a fake. Funding fixtures model already
// authenticated transparent inputs, not Firo UTXOs or authorization proofs.
class Pool final {
public:
    Pool(Config, Id genesis, std::map<Id,Amount> funding_fixture,
         std::shared_ptr<const ProofBackend> bloom = {});
    Result connect(const Block&);
    Result disconnect(const Id&);
    std::optional<Bytes> message(const SpendPQ&) const;
    Bytes ring(Amount denomination) const;
    Amount outstanding() const noexcept {return state_.outstanding;}
    Amount released() const noexcept {return state_.released;}
    bool spent(ByteView tag) const;
    bool funding_available(const Id& id) const {return state_.funding.contains(id);}
    const Id& tip() const noexcept {return state_.tip;}
    std::uint64_t height() const noexcept {return state_.height;}
private:
    struct State {
        Id tip{}; std::uint64_t height{}; Amount outstanding{},released{};
        std::map<Id,Amount> funding;
        std::map<Amount,Bytes> rings;
        std::map<Amount,std::size_t> remaining;
        std::set<Bytes> keys,tags;
    };
    Config config_; std::shared_ptr<const ProofBackend> bloom_; Engine engine_;
    State state_; std::vector<State> undo_;
    Result add_coins(State&,const std::vector<Coin>&) const;
    Result mint(State&,const MintPQ&) const;
    Result spend(State&,const SpendPQ&) const;
    bool add(Amount&,Amount) const noexcept;
    bool denomination(Amount a) const {return config_.denominations.contains(a);}
};
} // namespace sparkpq::pqpool
