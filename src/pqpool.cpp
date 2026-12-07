#include <sparkpq/pqpool.hpp>
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>
#include <type_traits>

namespace sparkpq::pqpool {
namespace {
constexpr std::size_t MAX_ITEMS=16, MAX_OPS=32, MAX_KEYS=4096, MAX_HISTORY=32;
constexpr std::size_t MAX_RING=256, MAX_SCRIPT=1024, MAX_PROOF_BYTES=32768;
bool nonzero(const Id& id){return std::any_of(id.begin(),id.end(),[](Byte x){return x!=0;});}
void append(Bytes& out,ByteView in){out.insert(out.end(),in.begin(),in.end());}
void integer(Bytes& out,std::uint64_t x,unsigned n){for(unsigned i=0;i<n;++i)out.push_back(static_cast<Byte>(x>>(8*i)));}
}
Pool::Pool(Config c,Id genesis,std::map<Id,Amount> funds,std::shared_ptr<const ProofBackend> bloom)
    :config_(std::move(c)),bloom_(std::move(bloom)),engine_(config_.profile,config_.chain,bloom_){
    if(!nonzero(genesis)||config_.max_money==0||config_.denominations.empty()||config_.denominations.size()>16||
       config_.profile.key_bytes>1024||config_.profile.tag_bytes>1024||funds.size()>MAX_KEYS)
        throw std::invalid_argument("pool configuration");
    for(auto a:config_.denominations)if(a==0||a>config_.max_money)throw std::invalid_argument("denomination");
    Amount total=0;for(const auto& [id,value]:funds)if(!nonzero(id)||value==0||!add(total,value))throw std::invalid_argument("funding fixture");
    state_.tip=genesis;state_.funding=std::move(funds);
}
bool Pool::add(Amount& a,Amount b) const noexcept {
    if(a>config_.max_money||b>config_.max_money-a)return false;
    a+=b;return true;
}
Bytes Pool::ring(Amount d) const {const auto it=state_.rings.find(d);return it==state_.rings.end()?Bytes{}:it->second;}
bool Pool::spent(ByteView tag) const {return state_.tags.contains(Bytes(tag.begin(),tag.end()));}
std::optional<Bytes> Pool::message(const SpendPQ& tx) const {
    const auto& p=config_.profile;
    if(tx.anchor!=state_.tip||tx.inputs.empty()||tx.inputs.size()>MAX_ITEMS||tx.coins.size()>MAX_ITEMS||
       tx.exits.size()>MAX_ITEMS||(tx.coins.empty()&&tx.exits.empty())||tx.fee>config_.max_money)return std::nullopt;
    Bytes out;constexpr std::string_view domain="FiroPQ/research/denomination/spend/v1";
    append(out,{reinterpret_cast<const Byte*>(domain.data()),domain.size()});append(out,config_.chain);append(out,p.parameter_id);
    append(out,tx.anchor);integer(out,tx.fee,8);integer(out,tx.inputs.size(),4);
    for(const auto& in:tx.inputs){const auto& s=in.signature;
        if(!denomination(in.denomination)||s.parameter_id!=p.parameter_id||s.chain_id!=config_.chain||s.tag.size()!=p.tag_bytes)return std::nullopt;
        integer(out,in.denomination,8);append(out,s.tag);
    }
    integer(out,tx.coins.size(),4);
    for(const auto& coin:tx.coins){if(!denomination(coin.denomination)||coin.key.size()!=p.key_bytes)return std::nullopt;
        integer(out,coin.denomination,8);append(out,coin.key);}
    integer(out,tx.exits.size(),4);
    for(const auto& exit:tx.exits){if(exit.amount==0||exit.amount>config_.max_money||exit.script.empty()||exit.script.size()>MAX_SCRIPT)return std::nullopt;
        integer(out,exit.amount,8);integer(out,exit.script.size(),4);append(out,exit.script);}
    if(out.size()>p.max_message_bytes)return std::nullopt;
    return out;
}
Result Pool::add_coins(State& next,const std::vector<Coin>& coins) const {
    const auto& p=config_.profile;
    for(const auto& c:coins){
        if(!denomination(c.denomination)||c.key.size()!=p.key_bytes||!bloom_->valid_key(p,c.key))return Result::Invalid;
        if(next.keys.contains(c.key))return Result::DuplicateKey;
        auto& r=next.rings[c.denomination];
        if(next.keys.size()>=MAX_KEYS||r.size()/p.key_bytes>=std::min<std::size_t>(MAX_RING,p.max_ring_members))return Result::ResourceLimit;
        if(!add(next.outstanding,c.denomination))return Result::Balance;
        next.keys.insert(c.key);append(r,c.key);++next.remaining[c.denomination];
    }
    return Result::Ok;
}
Result Pool::mint(State& next,const MintPQ& tx) const {
    if(tx.coins.empty()||tx.coins.size()>MAX_ITEMS)return Result::Invalid;
    const auto it=next.funding.find(tx.funding);if(it==next.funding.end())return Result::Funding;
    Amount total=0;if(!add(total,tx.fee))return Result::Balance;
    for(const auto& c:tx.coins)if(!denomination(c.denomination)||!add(total,c.denomination))return Result::Balance;
    if(total!=it->second)return Result::Balance;
    const auto result=add_coins(next,tx.coins);if(result!=Result::Ok)return result;
    if(!add(next.released,tx.fee))return Result::Balance;
    next.funding.erase(it);return Result::Ok;
}
Result Pool::spend(State& next,const SpendPQ& tx) const {
    auto msg=message(tx);if(!msg)return Result::Invalid;
    Amount input=0,output=0,released=0;if(!add(output,tx.fee)||!add(released,tx.fee))return Result::Balance;
    for(const auto& in:tx.inputs)if(!add(input,in.denomination))return Result::Balance;
    for(const auto& c:tx.coins)if(!add(output,c.denomination))return Result::Balance;
    for(const auto& e:tx.exits)if(!add(output,e.amount)||!add(released,e.amount))return Result::Balance;
    if(input!=output||input>next.outstanding)return Result::Balance;
    for(const auto& in:tx.inputs){
        const auto it=state_.rings.find(in.denomination); // immutable parent ring; no same-block mints
        if(it==state_.rings.end()||it->second.size()/config_.profile.key_bytes<2)return Result::Invalid;
        if(in.signature.proof.size()>MAX_PROOF_BYTES)return Result::ResourceLimit;
        if(next.tags.contains(in.signature.tag))return Result::DuplicateTag;
        auto v=engine_.verify({it->second},*msg,in.signature);
        if(v.status==Status::BackendUnavailable)return Result::Disabled;
        if(v.status==Status::BackendError)return Result::BackendError;
        if(v.status!=Status::Ok||!v.tag)return Result::InvalidProof;
        auto& remaining=next.remaining[in.denomination];if(remaining==0)return Result::Balance;
        if(next.tags.size()>=MAX_KEYS)return Result::ResourceLimit;
        --remaining;next.tags.emplace(v.tag->bytes().begin(),v.tag->bytes().end());
    }
    next.outstanding-=input;
    const auto result=add_coins(next,tx.coins);if(result!=Result::Ok)return result;
    if(!add(next.released,released))return Result::Balance;
    return Result::Ok;
}
Result Pool::connect(const Block& b){
    if(state_.height==std::numeric_limits<std::uint64_t>::max()||b.parent!=state_.tip||b.height!=state_.height+1||!nonzero(b.id)||b.id==b.parent)return Result::BadTip;
    if(config_.network!=Network::Regtest||!config_.research_regtest_opt_in||b.height<config_.activation_height||!bloom_)return Result::Disabled;
    if(b.operations.size()>MAX_OPS||undo_.size()>=MAX_HISTORY)return Result::ResourceLimit;
    try{
        if(!bloom_->supports(config_.profile))return Result::Disabled;
        State next=state_;
        for(const auto& op:b.operations){auto result=std::visit([&](const auto& t){
            using T=std::decay_t<decltype(t)>;if constexpr(std::is_same_v<T,MintPQ>)return mint(next,t);else return spend(next,t);},op);
            if(result!=Result::Ok)return result;}
        next.height=b.height;next.tip=b.id;undo_.push_back(state_);state_=std::move(next);return Result::Ok;
    }catch(...){return Result::BackendError;}
}
Result Pool::disconnect(const Id& id){if(id!=state_.tip||undo_.empty())return Result::BadTip;state_=std::move(undo_.back());undo_.pop_back();return Result::Ok;}
} // namespace sparkpq::pqpool
