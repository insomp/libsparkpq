#include <sparkpq/research.hpp>
#include <algorithm>
#include <limits>
#include <stdexcept>

namespace sparkpq::research {
namespace {
bool nonzero(const Id& x) { return std::any_of(x.begin(), x.end(), [](Byte b){return b != 0;}); }
void append(Bytes& out, ByteView bytes) { out.insert(out.end(), bytes.begin(), bytes.end()); }
void integer(Bytes& out, std::uint64_t n, unsigned width) {
    for(unsigned i=0;i<width;++i) out.push_back(static_cast<Byte>(n>>(8*i)));
}
bool limits_ok(const Limits& l) {
    return l.inputs>0 && l.inputs<=64 && l.outputs>0 && l.outputs<=64 &&
        l.field_bytes>0 && l.field_bytes<=RESEARCH_MAX_FIELD_BYTES &&
        l.ring_bytes>0 && l.ring_bytes<=l.block_ring_bytes && l.block_ring_bytes<= (1U<<28) &&
        l.block_transactions>0 && l.block_transactions<=256 && l.history>0 && l.history<=4096 &&
        l.total_tags>0 && l.total_tags<=1000000;
}
}
bool Gate::permits(std::uint64_t h) const noexcept {
    return network==Network::Regtest && explicitly_enable_research && h>=height;
}
std::optional<Bytes> message(const Spend& tx, const Engine& engine, const Limits& l) {
    const auto& p=engine.profile();
    if(!limits_ok(l) || tx.version!=1 || tx.inputs.empty() || tx.inputs.size()>l.inputs ||
       tx.outputs.empty() || tx.outputs.size()>l.outputs) return std::nullopt;
    Bytes out; const std::string_view domain="Firo/libsparkpq/research/spend/v1";
    append(out, ByteView(reinterpret_cast<const Byte*>(domain.data()),domain.size()));
    append(out,engine.chain_id()); append(out,p.parameter_id);
    integer(out,tx.version,4); integer(out,tx.fee,8); integer(out,tx.inputs.size(),4);
    for(const auto& i:tx.inputs) {
        const auto& s=i.signature;
        if(!nonzero(i.anchor) || s.parameter_id!=p.parameter_id || s.chain_id!=engine.chain_id() ||
           s.tag.size()!=p.tag_bytes || s.tag.size()>l.field_bytes) return std::nullopt;
        append(out,i.anchor); append(out,s.tag);
        if(out.size()>p.max_message_bytes) return std::nullopt;
    }
    integer(out,tx.outputs.size(),4);
    for(const auto& o:tx.outputs) {
        if(o.empty() || o.size()>l.field_bytes) return std::nullopt;
        integer(out,o.size(),4); append(out,o);
        if(out.size()>p.max_message_bytes) return std::nullopt;
    }
    if(out.size()>p.max_message_bytes) return std::nullopt;
    return out;
}
Ledger::Ledger(Engine e, Gate g, Limits l, std::shared_ptr<const CoverSets> c,
               std::shared_ptr<const MonetaryVerifier> m, Id genesis)
    :engine_(std::move(e)),gate_(g),limits_(l),covers_(std::move(c)),monetary_(std::move(m)),tip_(genesis) {
    if(!limits_ok(l)||!nonzero(genesis)) throw std::invalid_argument("research ledger config");
}
bool Ledger::spent(ByteView t) const { return tags_.contains(Bytes(t.begin(),t.end())); }
Result Ledger::connect(const Block& b) {
    if(height_==std::numeric_limits<std::uint64_t>::max() || b.height!=height_+1 ||
       b.parent!=tip_ || !nonzero(b.id) || b.id==tip_) return Result::BadTip;
    if(!gate_.permits(b.height)||!covers_||!monetary_) return Result::Disabled;
    if(b.spends.size()>limits_.block_transactions||history_.size()>=limits_.history) return Result::ResourceLimit;
    // Stage every mutation. Allocation failure/invalid later spend leaves state unchanged.
    try {
        std::set<Bytes> pending; std::size_t ring_work=0;
        for(const auto& tx:b.spends) {
            auto msg=message(tx,engine_,limits_);
            if(!msg || tx.balance_proof.empty() || tx.balance_proof.size()>limits_.field_bytes) return Result::Invalid;
            std::vector<VerifiedTag> verified;
            for(const auto& in:tx.inputs) {
                auto ring=covers_->resolve(in.anchor,height_); // parent height, not unconnected block
                if(!ring) return Result::MissingCoverSet;
                if(ring->size()>limits_.ring_bytes||ring->size()>limits_.block_ring_bytes-ring_work) return Result::ResourceLimit;
                ring_work+=ring->size();
                auto v=engine_.verify({*ring},*msg,in.signature);
                if(v.status==Status::BackendUnavailable) return Result::Disabled;
                if(v.status==Status::BackendError) return Result::BackendError;
                if(v.status!=Status::Ok||!v.tag) return Result::InvalidProof;
                auto bytes=v.tag->bytes(); Bytes tag(bytes.begin(),bytes.end());
                if(tags_.contains(tag)||!pending.insert(tag).second) return Result::DuplicateTag;
                if(pending.size()>limits_.total_tags-tags_.size()) return Result::ResourceLimit;
                verified.push_back(std::move(*v.tag));
            }
            if(!monetary_->verify(tx,*msg,verified,height_)) return Result::InvalidProof;
        }
        Undo u{tip_,{pending.begin(),pending.end()}};
        history_.push_back(std::move(u)); // last potentially allocating mutation
        tags_.merge(pending); // same allocator, byte-vector comparison cannot throw
        tip_=b.id; height_=b.height;
        return Result::Ok;
    } catch(...) { return Result::BackendError; }
}
Result Ledger::disconnect(const Id& tip) {
    if(tip!=tip_||history_.empty()) return Result::BadTip;
    for(const auto& t:history_.back().tags) tags_.erase(t);
    tip_=history_.back().previous; --height_; history_.pop_back();
    return Result::Ok;
}
}
