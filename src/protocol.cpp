#include <sparkpq/protocol.hpp>
#include <algorithm>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace sparkpq {
namespace {
constexpr std::array<Byte, 5> MAGIC{'S','P','Q','R',1};
constexpr std::string_view STATEMENT_DOMAIN = "Firo/libsparkpq/research/statement/v1";
constexpr std::size_t HEADER_SIZE = MAGIC.size() + 32 + 32 + 4;
bool nonzero(const Id& id) noexcept {
    return std::any_of(id.begin(), id.end(), [](Byte b) { return b != 0; });
}
std::array<Byte, 4> le32(std::uint32_t n) noexcept {
    return {static_cast<Byte>(n), static_cast<Byte>(n >> 8),
            static_cast<Byte>(n >> 16), static_cast<Byte>(n >> 24)};
}
std::uint32_t read32(ByteView v) noexcept {
    return std::uint32_t{v[0]} | (std::uint32_t{v[1]} << 8) |
           (std::uint32_t{v[2]} << 16) | (std::uint32_t{v[3]} << 24);
}
void append(Bytes& out, ByteView bytes) { out.insert(out.end(), bytes.begin(), bytes.end()); }
bool equal(ByteView a, ByteView b) noexcept {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}
bool valid_ring(const Profile& p, RingView r) noexcept {
    return p.valid() && r.keys.size() % p.key_bytes == 0 &&
           r.count(p) >= 2 && r.count(p) <= p.max_ring_members;
}
bool valid_envelope(const Profile& p, const Id& chain, const Signature& sig) noexcept {
    return p.valid() && nonzero(chain) && sig.parameter_id == p.parameter_id &&
           sig.chain_id == chain && sig.tag.size() == p.tag_bytes &&
           !sig.proof.empty() && sig.proof.size() <= p.max_proof_bytes;
}
}
bool Profile::valid() const noexcept {
    return nonzero(parameter_id) && key_bytes > 0 && key_bytes <= 65536 &&
           tag_bytes > 0 && tag_bytes <= 65536 && witness_bytes > 0 &&
           witness_bytes <= RESEARCH_MAX_FIELD_BYTES && max_ring_members >= 2 &&
           max_ring_members <= RESEARCH_MAX_RING_MEMBERS &&
           max_message_bytes <= RESEARCH_MAX_FIELD_BYTES && max_proof_bytes > 0 &&
           max_proof_bytes <= RESEARCH_MAX_FIELD_BYTES;
}
std::size_t RingView::count(const Profile& p) const noexcept {
    return p.key_bytes == 0 ? 0 : keys.size() / p.key_bytes;
}
ByteView RingView::at(const Profile& p, std::size_t i) const {
    if (!valid_ring(p, *this) || i >= count(p)) throw std::out_of_range("ring index");
    return keys.subspan(i * p.key_bytes, p.key_bytes);
}
bool valid_statement_shape(const Statement& st) noexcept {
    return nonzero(st.chain_id) && valid_ring(st.profile, st.ring) &&
           st.message.size() <= st.profile.max_message_bytes &&
           st.tag.size() == st.profile.tag_bytes;
}
void write_research_statement(const Statement& st, const Sink& sink) {
    if (!valid_statement_shape(st) || !sink) throw std::invalid_argument("statement shape");
    // Field lengths are either fixed or explicitly framed. Stream the ring
    // without a second copy. This is not a specification of Fiat-Shamir.
    sink(ByteView(reinterpret_cast<const Byte*>(STATEMENT_DOMAIN.data()), STATEMENT_DOMAIN.size()));
    sink(st.profile.parameter_id);
    sink(st.chain_id);
    const auto key_width = le32(st.profile.key_bytes);
    const auto ring_size = le32(static_cast<std::uint32_t>(st.ring.count(st.profile)));
    const auto message_size = le32(static_cast<std::uint32_t>(st.message.size()));
    const auto tag_size = le32(static_cast<std::uint32_t>(st.tag.size()));
    sink(key_width); sink(ring_size); sink(st.ring.keys);
    sink(message_size); sink(st.message);
    sink(tag_size); sink(st.tag);
}
Bytes encode_research_signature(const Profile& p, const Id& chain, const Signature& sig) {
    if (!valid_envelope(p, chain, sig)) throw std::invalid_argument("signature envelope");
    Bytes out;
    out.reserve(HEADER_SIZE + sig.tag.size() + sig.proof.size());
    append(out, MAGIC); append(out, sig.parameter_id); append(out, sig.chain_id);
    const auto proof_size = le32(static_cast<std::uint32_t>(sig.proof.size()));
    append(out, proof_size); append(out, sig.tag); append(out, sig.proof);
    return out;
}
std::optional<Signature> decode_research_signature(const Profile& p, const Id& chain, ByteView in) {
    if (!p.valid() || !nonzero(chain) || in.size() < HEADER_SIZE ||
        !equal(in.first(MAGIC.size()), MAGIC) ||
        !equal(in.subspan(MAGIC.size(), 32), p.parameter_id) ||
        !equal(in.subspan(MAGIC.size() + 32, 32), chain)) return std::nullopt;
    const auto proof_size = read32(in.subspan(HEADER_SIZE - 4, 4));
    if (proof_size == 0 || proof_size > p.max_proof_bytes ||
        in.size() != HEADER_SIZE + p.tag_bytes + proof_size) return std::nullopt;
    const auto tag = in.subspan(HEADER_SIZE, p.tag_bytes);
    const auto proof = in.subspan(HEADER_SIZE + p.tag_bytes, proof_size);
    return Signature{p.parameter_id, chain, Bytes(tag.begin(), tag.end()), Bytes(proof.begin(), proof.end())};
}
const char* status_name(Status s) noexcept {
    switch (s) {
    case Status::Ok: return "ok";
    case Status::InvalidInput: return "invalid input";
    case Status::WrongDomain: return "wrong domain";
    case Status::BackendUnavailable: return "proof backend unavailable";
    case Status::InvalidProof: return "invalid proof";
    case Status::BackendError: return "backend error";
    }
    return "unknown status";
}
VerifiedTag::VerifiedTag(Id p, Id c, Bytes tag)
    : parameter_id_(p), chain_id_(c), tag_(std::move(tag)) {}
bool linked(const VerifiedTag& a, const VerifiedTag& b) noexcept {
    // Moved-from objects may have empty tags; never treat them as valid tags.
    return !a.bytes().empty() && !b.bytes().empty() && a.parameter_id() == b.parameter_id() &&
           a.chain_id() == b.chain_id() && equal(a.bytes(), b.bytes());
}
Engine::Engine(Profile p, Id chain, std::shared_ptr<const ProofBackend> backend)
    : profile_(p), chain_id_(chain), backend_(std::move(backend)) {
    if (!profile_.valid() || !nonzero(chain_id_)) throw std::invalid_argument("profile or chain id");
}
bool Engine::valid_ring_keys(RingView ring) const {
    const auto n = ring.count(profile_);
    for (std::size_t i = 0; i < n; ++i)
        if (!backend_->valid_key(profile_, ring.at(profile_, i))) return false;
    return true;
}
SignResult Engine::sign(RingView ring, ByteView message, std::size_t index, ByteView secret) const {
    if (!valid_ring(profile_, ring) || message.size() > profile_.max_message_bytes ||
        index >= ring.count(profile_) || secret.size() != profile_.witness_bytes ||
        std::any_of(secret.begin(), secret.end(), [](Byte b) { return b > 1; }))
        return {Status::InvalidInput, std::nullopt};
    if (!backend_) return {Status::BackendUnavailable, std::nullopt};
    try {
        if (!backend_->supports(profile_)) return {Status::BackendUnavailable, std::nullopt};
        if (!valid_ring_keys(ring)) return {Status::InvalidInput, std::nullopt};
        auto tag = backend_->derive_tag(profile_, secret);
        if (tag.size() != profile_.tag_bytes || !backend_->valid_tag(profile_, tag))
            return {Status::BackendError, std::nullopt};
        const Statement st{profile_, chain_id_, ring, message, tag};
        auto proof = backend_->prove(st, index, secret);
        if (proof.empty() || proof.size() > profile_.max_proof_bytes)
            return {Status::BackendError, std::nullopt};
        if (!backend_->verify(st, proof)) return {Status::InvalidProof, std::nullopt};
        return {Status::Ok, Signature{profile_.parameter_id, chain_id_, std::move(tag), std::move(proof)}};
    } catch (...) { return {Status::BackendError, std::nullopt}; }
}
VerifyResult Engine::verify(RingView ring, ByteView message, const Signature& sig) const {
    if (sig.parameter_id != profile_.parameter_id || sig.chain_id != chain_id_)
        return {Status::WrongDomain, std::nullopt};
    const Statement st{profile_, chain_id_, ring, message, sig.tag};
    if (!valid_statement_shape(st) || !valid_envelope(profile_, chain_id_, sig))
        return {Status::InvalidInput, std::nullopt};
    if (!backend_) return {Status::BackendUnavailable, std::nullopt};
    try {
        if (!backend_->supports(profile_)) return {Status::BackendUnavailable, std::nullopt};
        if (!valid_ring_keys(ring) || !backend_->valid_tag(profile_, sig.tag))
            return {Status::InvalidInput, std::nullopt};
        if (!backend_->verify(st, sig.proof)) return {Status::InvalidProof, std::nullopt};
        return {Status::Ok, VerifiedTag(profile_.parameter_id, chain_id_, sig.tag)};
    } catch (...) { return {Status::BackendError, std::nullopt}; }
}
} // namespace sparkpq
