#pragma once
#include <bloom/lrs.h>
#include <map>
#include <iosfwd>
#include <set>
#include <variant>

namespace sparkpq::native_bloom {
// New experimental proof composition. No security claims or Firo consensus use.
// Caller-supplied seeds MUST be independent/unpredictable in any future real wallet.
using Bytes=std::vector<uint8_t>;
using Seed=bloom::Seed;
using Amount=uint64_t;
// Host-authenticated outpoint identity, not a funding authorization.
Seed funding_id(const Seed& chain,const Seed& txid,uint32_t output);
using Coeffs=std::vector<uint16_t>;
inline constexpr Amount MAX_AMOUNT=21000000ULL*100000000ULL;
inline constexpr std::size_t R=24, MAX_ITEMS=2, MAX_RING=4096, MAX_COVER=2097152;
struct Opening { Amount amount{}; bloom::PolyVec randomness; };
struct Coin { Coeffs key; bloom::Poly commitment{}; Bytes note; };
struct Owned { Coin coin; Opening opening; bloom::SecretKey secret; };
struct Payment { Amount amount{}; Bytes script; };
struct Input { Coeffs tag; bloom::Poly refreshed{}; Bytes proof; };
struct MintPQ { Seed funding{}; Amount fee{}; std::vector<Coin> coins; Bytes value_proof; };
struct SpendPQ {
    Seed anchor{}; Amount fee{}; std::vector<Input> inputs;
    std::size_t cover_start{0}, cover_count{64};
    std::vector<Coin> coins; std::vector<Payment> exits; Bytes value_proof;
};
struct SpendWitness { std::size_t index{}; Owned owner; Opening refreshed; };
class Suite {
public:
    explicit Suite(Seed setup_seed,bool offline_experiment=false);
    bool offline_experiment()const{return offline_;}
    std::size_t key_columns()const{return offline_?56:16;}
    // Experimental split binary witness; never enable for real funds.
    bloom::SecretKey offline_recipient(const Seed&)const;
    bloom::SecretKey offline_mask(const Seed&)const;
    Coeffs public_key(const bloom::SecretKey&)const;
    Coeffs masked_key(const Coeffs&,const Seed&)const;
    bloom::SecretKey offline_recover(const Seed& recipient,const Seed& mask)const;
    Owned coin(Amount, const Seed& key_seed, const Seed& blind_seed, Bytes note) const;
    Opening blind(Amount,const Seed&) const;
    bloom::Poly commit(const Opening&) const;
    Coeffs tag(const bloom::SecretKey&) const;
    Bytes sign_member(const std::vector<Coin>&,const SpendWitness&,const Input&,const Bytes&,const Seed&) const;
    bool verify_member(const std::vector<Coin>&,const Input&,const Bytes&) const;
    // Isolated one-input, at most one private output experiment. PUBLIC LINEAR TAG.
    // Not accepted by LabPool or any node. No secure parameters or privacy claim.
    Bytes prove_unified(const std::vector<Coin>& ring,std::size_t index,const Owned& input,
                        const std::vector<Coin>& outputs,const std::vector<Opening>& output_openings,
                        Amount public_out,const Coeffs& tag,const Bytes& message,const Seed& randomness)const;
    bool verify_unified(const std::vector<Coin>& ring,const std::vector<Coin>& outputs,
                        Amount public_out,const Coeffs& tag,const Bytes& message,const Bytes& proof)const;
    // Packed synthetic-ring benchmark only; digest is computed by the caller
    // from the exact immutable ring. Never expose as a consensus verifier.
    Bytes prove_packed_lab(const bloom::Ring&,const Seed& digest,std::size_t index,const Owned&,
                          const std::vector<Coin>&,const std::vector<Opening>&,Amount,
                          const Coeffs&,const Seed& randomness,bool compact=false,bool hinted=false,bool derived=false)const;
    bool verify_packed_lab(const bloom::Ring&,const Seed& digest,const std::vector<Coin>&,
                           Amount,const Coeffs&,const Bytes&,bool compact=false,bool hinted=false,bool derived=false)const;
    // Lossless experimental codec of the existing proof; not a consensus format.
    Bytes pack_response_lab(unsigned k,const std::vector<Coin>&,Amount,const Bytes&,bool compact)const;
    Bytes unpack_response_lab(unsigned k,const std::vector<Coin>&,Amount,const Bytes&,bool compact)const;
    std::array<std::size_t,3> proof_bits_lab(unsigned k,const std::vector<Coin>&,Amount,const Bytes&,bool compact)const;
    // Export only public masked responses of a verified deterministic lab proof.
    void export_hinted_response_lab(unsigned k,const std::vector<Coin>&,Amount,const Bytes&,std::ostream&)const;
    Bytes pack_hinted_lab(unsigned k,const std::vector<Coin>&,Amount,const Bytes&,bool derived)const;
    Bytes unpack_hinted_lab(unsigned k,const std::vector<Coin>&,Amount,const Bytes&,bool derived)const;
    Bytes prove_values(const std::vector<bloom::Poly>& inputs,const std::vector<Coin>& outputs,
                       Amount public_in,Amount public_out,const std::vector<Opening>&,
                       const Bytes& message,const Seed&) const;
    bool verify_values(const std::vector<bloom::Poly>& inputs,const std::vector<Coin>& outputs,
                       Amount public_in,Amount public_out,const Bytes& message,const Bytes& proof) const;
    bool valid_coin(const Coin&)const;
    const Seed& seed()const{return seed_;}
private:
    Seed seed_;
    bool offline_;
    bloom::PublicParams base_;
    bloom::PolyVec H_;
    bloom::Poly G_;
    bloom::PublicParams member_params(unsigned k)const;
    bloom::Ring member_ring(const std::vector<Coin>&,const bloom::Poly&,unsigned k)const;
    bloom::PublicParams unified_params(unsigned k,const std::vector<Coin>& outputs,Amount public_out,bool compact=false,bool derived=false)const;
    bloom::Ring unified_ring(const std::vector<Coin>&)const;
    Bytes unified_message(const std::vector<Coin>& ring,const std::vector<Coin>& outputs,
                          Amount public_out,const Coeffs& tag,const Bytes& message)const;
};
using Operation=std::variant<MintPQ,SpendPQ>;
struct Block {Seed id{},parent{}; uint64_t height{}; std::vector<Operation> ops;};
enum class Result { Ok, Invalid, BadTip, Funding, Balance, DuplicateKey, DuplicateTag, InvalidProof, Limit };
class LabPool {
public:
    LabPool(Suite,Seed chain,Seed genesis,std::map<Seed,Amount> funding);
    Bytes message(const MintPQ&)const;
    Bytes message(const SpendPQ&)const;
    std::vector<Coin> cover(const SpendPQ&)const;
    const std::vector<Coin>& ring()const{return state_.coins;}
    const Seed& tip()const{return state_.tip;}
    const Seed& chain()const{return chain_;}
    const Seed& suite_seed()const{return suite_.seed();}
    uint64_t height()const{return state_.height;}
    Amount outstanding()const{return state_.outstanding;}
    bool spent(const Coeffs& t)const{return state_.tags.contains(t);}
    bool funding_available(const Seed& f)const{return state_.funding.contains(f);}
    Result connect(const Block&);
    Result disconnect(const Seed&);
private:
    struct State {Seed tip{};uint64_t height{};Amount outstanding{};std::map<Seed,Amount> funding;
                  std::vector<Coin> coins;std::set<Coeffs> keys,tags;};
    Suite suite_;Seed chain_;State state_;std::vector<State> undo_;
    Result add(State&,const std::vector<Coin>&)const;
    Result mint(State&,const MintPQ&)const;
    Result spend(State&,const SpendPQ&)const;
};
}
