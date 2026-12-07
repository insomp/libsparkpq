#pragma once
#include <sparkpq/protocol.hpp>

namespace sparkpq::stern {
// Independent experimental Stern-style construction. NOT BLOOM; no approved
// parameters, no QROM proof, no constant-time implementation. Never real funds.
using Row = std::vector<std::uint32_t>;
using Matrix = std::vector<Row>;
class Backend final : public ProofBackend {
public:
    Backend(std::uint32_t q, Matrix a, Matrix b);
    const Profile& profile() const noexcept { return profile_; }
    Bytes public_key(ByteView secret) const;
    Bytes generate_secret() const;
    bool supports(const Profile&) const override;
    bool valid_key(const Profile&, ByteView) const override;
    bool valid_tag(const Profile&, ByteView) const override;
    Bytes derive_tag(const Profile&, ByteView secret) const override;
    Bytes prove(const Statement&, std::size_t index, ByteView secret) const override;
    bool verify(const Statement&, ByteView proof) const override;
private:
    struct Relation { Matrix m; Row y; Bytes statement; std::size_t d; };
    Relation relation(const Statement&) const;
    std::uint32_t q_;
    Matrix a_, b_;
    Profile profile_;
};
} // namespace sparkpq::stern
