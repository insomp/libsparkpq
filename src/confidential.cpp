#include <sparkpq/confidential.hpp>
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <type_traits>
#include <utility>

namespace sparkpq::confidential {
namespace {
constexpr std::size_t MAX_ITEMS=16, MAX_OPS=32, MAX_RING=256, MAX_HISTORY=32, MAX_FUNDING=4096;
constexpr std::size_t MAX_SCRIPT=1024, MAX_LRS=32768;
bool nonzero(const Id& id){return std::any_of(id.begin(),id.end(),[](Byte x){return x!=0;});}
void append(Bytes& out,ByteView in){out.insert(out.end(),in.begin(),in.end());}
void integer(Bytes& out,std::uint64_t x,unsigned n){for(unsigned i=0;i<n;++i)out.push_back(static_cast<Byte>(x>>(8*i)));}
void field(Bytes& out,ByteView b){integer(out,b.size(),4);append(out,b);}
void domain(Bytes& out,std::string_view s,const Config& c){append(out,{reinterpret_cast<const Byte*>(s.data()),s.size()});append(out,c.chain);append(out,c.profile.parameter_id);append(out,c.value_suite);}
void coin_fields(Bytes& out,const Coin& c){field(out,c.key);field(out,c.commitment);field(out,c.note);}
}
Pool::Pool(Config c,Id genesis,std::map<Id,Amount> funds,std::shared_ptr<const LinkedBloomBackend> bloom,std::shared_ptr<const ValueVerifier> values)
    :config_(std::move(c)),bloom_(std::move(bloom)),values_(std::move(values)),engine_(config_.profile,config_.chain,bloom_){
    if(!nonzero(genesis)||!nonzero(config_.value_suite)||config_.max_money==0||config_.profile.key_bytes>1024||
       config_.profile.tag_bytes>1024||config_.commitment_bytes==0||config_.commitment_bytes>4096||
       config_.selector_bytes==0||config_.selector_bytes>4096||config_.max_note_bytes==0||config_.max_note_bytes>4096||config_.max_value_proof_bytes==0||
       config_.max_value_proof_bytes>RESEARCH_MAX_FIELD_BYTES||funds.size()>MAX_FUNDING)throw std::invalid_argument("pool configuration");
    Amount total=0;for(const auto& [id,value]:funds)if(!nonzero(id)||value==0||!add(total,value))throw std::invalid_argument("funding fixture");
    state_.tip=genesis;state_.funding=std::move(funds);
}
bool Pool::add(Amount& a,Amount b)const noexcept {if(a>config_.max_money||b>config_.max_money-a)return false;a+=b;return true;}
bool Pool::coin_shape(const Coin& c)const {return c.key.size()==config_.profile.key_bytes&&c.commitment.size()==config_.commitment_bytes&&!c.note.empty()&&c.note.size()<=config_.max_note_bytes;}
Bytes Pool::ring_keys()const {Bytes out;for(const auto& c:state_.coins)append(out,c.key);return out;}
bool Pool::spent(ByteView t)const{return state_.tags.contains(Bytes(t.begin(),t.end()));}
std::optional<Bytes> Pool::message(const MintPQ& tx)const{
    if(!nonzero(tx.funding)||tx.coins.empty()||tx.coins.size()>MAX_ITEMS||tx.fee>config_.max_money)return std::nullopt;
    Bytes out;domain(out,"FiroPQ/research/confidential/linked-mint/v2",config_);append(out,tx.funding);integer(out,tx.fee,8);integer(out,tx.coins.size(),4);
    for(const auto& c:tx.coins){if(!coin_shape(c))return std::nullopt;coin_fields(out,c);if(out.size()>config_.profile.max_message_bytes)return std::nullopt;}
    return out;
}
std::optional<Bytes> Pool::message(const SpendPQ& tx)const{
    if(tx.anchor!=state_.tip||tx.selectors.size()!=tx.inputs.size()||tx.inputs.empty()||tx.inputs.size()>MAX_ITEMS||tx.coins.size()>MAX_ITEMS||tx.exits.size()>MAX_ITEMS||(tx.coins.empty()&&tx.exits.empty())||tx.fee>config_.max_money)return std::nullopt;
    Bytes out;domain(out,"FiroPQ/research/confidential/linked-spend/v2",config_);append(out,tx.anchor);integer(out,tx.fee,8);integer(out,tx.inputs.size(),4);
    for(std::size_t i=0;i<tx.inputs.size();++i){const auto& in=tx.inputs[i];const auto& d=tx.selectors[i];
        if(in.parameter_id!=config_.profile.parameter_id||in.chain_id!=config_.chain||in.tag.size()!=config_.profile.tag_bytes||d.size()!=config_.selector_bytes)return std::nullopt;
        field(out,in.tag);field(out,d);if(out.size()>config_.profile.max_message_bytes)return std::nullopt;}
    integer(out,tx.coins.size(),4);for(const auto& c:tx.coins){if(!coin_shape(c))return std::nullopt;coin_fields(out,c);if(out.size()>config_.profile.max_message_bytes)return std::nullopt;}
    integer(out,tx.exits.size(),4);for(const auto& p:tx.exits){if(p.amount==0||p.amount>config_.max_money||p.script.empty()||p.script.size()>MAX_SCRIPT)return std::nullopt;integer(out,p.amount,8);field(out,p.script);}
    if(out.size()>config_.profile.max_message_bytes)return std::nullopt;
    return out;
}
Result Pool::add_coins(State& next,const std::vector<Coin>& coins)const{
    for(const auto& c:coins){if(!coin_shape(c)||!bloom_->valid_key(config_.profile,c.key))return Result::Invalid;
        if(next.keys.contains(c.key))return Result::DuplicateKey;
        if(next.coins.size()>=std::min<std::size_t>(MAX_RING,config_.profile.max_ring_members))return Result::ResourceLimit;
        next.keys.insert(c.key);next.coins.push_back(c);}
    return Result::Ok;
}
Result Pool::mint(State& next,const MintPQ& tx)const{
    auto msg=message(tx);if(!msg||tx.value_proof.empty())return Result::Invalid;
    if(tx.value_proof.size()>config_.max_value_proof_bytes)return Result::ResourceLimit;
    const auto it=next.funding.find(tx.funding);if(it==next.funding.end())return Result::Funding;
    if(tx.fee>=it->second)return Result::Balance;
    if(!values_->verify_mint(config_,tx,it->second,*msg))return Result::InvalidProof;
    auto result=add_coins(next,tx.coins);if(result!=Result::Ok)return result;
    if(!add(next.outstanding,it->second-tx.fee)||!add(next.released,tx.fee))return Result::Balance;
    next.funding.erase(it);return Result::Ok;
}
Result Pool::spend(State& next,const SpendPQ& tx)const{
    auto msg=message(tx);if(!msg||tx.value_proof.empty()||state_.coins.size()<2)return Result::Invalid;
    if(tx.value_proof.size()>config_.max_value_proof_bytes)return Result::ResourceLimit;
    Amount public_out=tx.fee;for(const auto& p:tx.exits)if(!add(public_out,p.amount))return Result::Balance;
    if(public_out>next.outstanding)return Result::Balance;
    const auto ring=ring_keys();std::vector<VerifiedTag> verified;verified.reserve(tx.inputs.size());
    for(std::size_t i=0;i<tx.inputs.size();++i){const auto& in=tx.inputs[i];
        if(in.proof.size()>MAX_LRS)return Result::ResourceLimit;
        if(next.tags.contains(in.tag))return Result::DuplicateTag;
        auto v=engine_.verify({ring},*msg,in);if(v.status==Status::BackendUnavailable)return Result::Disabled;
        if(v.status==Status::BackendError)return Result::BackendError;
        if(v.status!=Status::Ok||!v.tag)return Result::InvalidProof;
        const Statement statement{config_.profile,config_.chain,{ring},*msg,in.tag};
        if(!bloom_->valid_selector(config_,tx.selectors[i])||
           !bloom_->verify_linked(config_,statement,tx.selectors[i],in.proof))return Result::InvalidProof;
        next.tags.emplace(v.tag->bytes().begin(),v.tag->bytes().end());verified.push_back(std::move(*v.tag));}
    // This MUST validate range, integer conservation AND the actual selected
    // member for every verified tag, in the exact immutable parent ring.
    if(!values_->verify_spend(config_,tx,state_.coins,verified,*msg))return Result::InvalidProof;
    auto result=add_coins(next,tx.coins);if(result!=Result::Ok)return result;
    next.outstanding-=public_out;if(!add(next.released,public_out))return Result::Balance;
    return Result::Ok;
}
Result Pool::connect(const Block& b){
    if(state_.height==std::numeric_limits<std::uint64_t>::max()||b.parent!=state_.tip||b.height!=state_.height+1||!nonzero(b.id)||b.id==b.parent)return Result::BadTip;
    if(config_.network!=Network::Regtest||!config_.research_regtest_opt_in||b.height<config_.activation_height||!bloom_||!values_)return Result::Disabled;
    if(b.operations.size()>MAX_OPS||undo_.size()>=MAX_HISTORY)return Result::ResourceLimit;
    try{if(!bloom_->supports(config_.profile)||!bloom_->supports_linkage(config_)||!values_->supports(config_))return Result::Disabled;State next=state_;
        for(const auto& op:b.operations){auto r=std::visit([&](const auto& t){using T=std::decay_t<decltype(t)>;if constexpr(std::is_same_v<T,MintPQ>)return mint(next,t);else return spend(next,t);},op);if(r!=Result::Ok)return r;}
        next.height=b.height;next.tip=b.id;undo_.push_back(state_);state_=std::move(next);return Result::Ok;
    }catch(...){return Result::BackendError;}
}
Result Pool::disconnect(const Id& id){if(id!=state_.tip||undo_.empty())return Result::BadTip;state_=std::move(undo_.back());undo_.pop_back();return Result::Ok;}
} // namespace sparkpq::confidential
