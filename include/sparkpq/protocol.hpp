#pragma once
#include <sparkpq/reference.hpp>
#include <array>
#include <functional>
#include <memory>
#include <optional>

namespace sparkpq {
using Id = std::array<Byte, 32>;
inline constexpr std::uint32_t RESEARCH_MAX_RING_MEMBERS = 1U << 24;
inline constexpr std::uint32_t RESEARCH_MAX_FIELD_BYTES = 1U << 20;

// All limits and identifiers must be provided by the caller. No approved
// security profile exists here. The parameter ID must commit to the entire
// suite (including A, B, encodings and transcript); this library does not
// calculate or authenticate that ID.
struct Profile {
    Id parameter_id{};
    std::uint32_t key_bytes{};
    std::uint32_t tag_bytes{};
    std::uint32_t witness_bytes{};
    std::uint32_t max_ring_members{};
    std::uint32_t max_message_bytes{};
    std::uint32_t max_proof_bytes{};
    bool valid() const noexcept;
};

// Ordered, fixed-width, contiguous public-key bytes, borrowed without copying.
// Caller resolves a canonical ring from trusted chain state, not from a peer.
struct RingView {
    ByteView keys;
    std::size_t count(const Profile& profile) const noexcept;
    ByteView at(const Profile& profile, std::size_t i) const;
};
struct Signature {
    Id parameter_id{};
    Id chain_id{};
    Bytes tag;
    Bytes proof;
};

// Borrowed views only. All spans must remain valid during the call.
struct Statement {
    const Profile& profile;
    const Id& chain_id;
    RingView ring;
    ByteView message;
    ByteView tag;
};
bool valid_statement_shape(const Statement& statement) noexcept;
// An experimental, unambiguous streaming statement representation, not
// the authors' Fiat-Shamir transcript. No hash or challenge is selected.
using Sink = std::function<void(ByteView)>;
void write_research_statement(const Statement& statement, const Sink& sink);

// Experimental envelope only. No consensus/wire format is being proposed.
// Decode verifies shape/domain, never cryptographic proof validity.
Bytes encode_research_signature(const Profile& profile, const Id& chain_id,
                               const Signature& signature);
std::optional<Signature> decode_research_signature(const Profile& profile,
                               const Id& chain_id, ByteView bytes);

// TRUSTED cryptographic provider boundary. No production implementation is
// supplied. Implementations must validate canonical encodings, enforce the
// exact binary/non-sign-invariant membership relation AND u=B*s in ONE proof,
// bind all statement fields, use secure randomness and reject invalid proofs.
// They must not leak the witness, and must provide their own exact transcript.
class ProofBackend {
public:
    virtual ~ProofBackend() = default;
    virtual bool supports(const Profile& profile) const = 0;
    virtual bool valid_key(const Profile& profile, ByteView key) const = 0;
    virtual bool valid_tag(const Profile& profile, ByteView tag) const = 0;
    virtual Bytes derive_tag(const Profile& profile, ByteView binary_secret) const = 0;
    virtual Bytes prove(const Statement& statement, std::size_t signer_index,
                        ByteView binary_secret) const = 0;
    virtual bool verify(const Statement& statement, ByteView proof) const = 0;
};

enum class Status {
    Ok, InvalidInput, WrongDomain, BackendUnavailable, InvalidProof, BackendError
};
const char* status_name(Status status) noexcept;

// Constructible only by Engine after a trusted backend reports verification.
// The domain separates unrelated protocols/chains; never reset an existing
// spend namespace merely because a wire version or proof backend changes.
class VerifiedTag final {
public:
    VerifiedTag(const VerifiedTag&) = default;
    VerifiedTag(VerifiedTag&&) noexcept = default;
    VerifiedTag& operator=(const VerifiedTag&) = default;
    VerifiedTag& operator=(VerifiedTag&&) noexcept = default;
    const Id& parameter_id() const noexcept { return parameter_id_; }
    const Id& chain_id() const noexcept { return chain_id_; }
    ByteView bytes() const noexcept { return tag_; }
private:
    friend class Engine;
    VerifiedTag(Id parameter_id, Id chain_id, Bytes tag);
    Id parameter_id_;
    Id chain_id_;
    Bytes tag_;
};
bool linked(const VerifiedTag& a, const VerifiedTag& b) noexcept;

struct SignResult {
    Status status{Status::BackendUnavailable};
    std::optional<Signature> signature;
};
struct VerifyResult {
    Status status{Status::BackendUnavailable};
    std::optional<VerifiedTag> tag;
};

// The default (no backend) is deliberately fail-closed. There is no built-in
// path capable of signing or accepting a proof. Do not link into consensus.
class Engine final {
public:
    Engine(Profile profile, Id chain_id,
           std::shared_ptr<const ProofBackend> backend = {});
    const Profile& profile() const noexcept { return profile_; }
    const Id& chain_id() const noexcept { return chain_id_; }
    SignResult sign(RingView ring, ByteView message, std::size_t signer_index,
                    ByteView binary_secret) const;
    VerifyResult verify(RingView ring, ByteView message, const Signature& signature) const;
private:
    bool valid_ring_keys(RingView ring) const;
    Profile profile_;
    Id chain_id_;
    std::shared_ptr<const ProofBackend> backend_;
};
} // namespace sparkpq
