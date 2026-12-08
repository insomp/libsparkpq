#pragma once
#include "diversified_kyber.hpp"
#include "shielded_note_v6.hpp"
#include "shielded_owner_v6.hpp"
#include <filesystem>
#include <optional>

namespace sparkpq::shielded::v6::wallet {
using native_bloom::OfflineSuite;
using native_bloom::threshold::Policy;
inline constexpr uint32_t address_limit=1u<<20;
struct Address {
    Seed chain{};
    dk::D d{};
    dk::Public t{};
    Coeffs Q;
    Policy roles;
};
struct Incoming {
    ~Incoming();
    std::vector<uint32_t> issued; // Sorted local issuance history or exported snapshot.
    Seed chain{},z{},kdiv{};
    Coeffs Q;
    Policy roles;
};
struct FullView { ~FullView(); Incoming incoming; owner::NullifierKey nk; };
struct Wallet { ~Wallet(); FullView view; owner::SpendKey spending; };
struct Receipt {
    ~Receipt();
    uint32_t index{};
    values::Opening opening{};
    owner::Diversifier delta{};
    std::array<Seed,3> address_masks{}, masks{};
    Bytes memo;
};
struct Payment { ~Payment(); FundedCoin note; values::Opening opening; };
Wallet derive(const OfflineSuite&,const Seed& chain,const Seed& private_root,const Policy& base_roles);
Wallet load_wallet(const OfflineSuite&,const Seed& chain,const std::filesystem::path& private_directory);
// The Linux wallet tool records issuance durably before returning a descriptor.
#ifdef __linux__
Address issue_address(const OfflineSuite&,const Seed& chain,const std::filesystem::path& private_directory,uint32_t index);
#endif
// Pure derivation for reconstructing previously issued descriptors.
Address address(const OfflineSuite&,const Incoming&,uint32_t index);
Payment pay(const OfflineSuite&,const Address&,uint8_t asset,uint64_t amount,bool issuance=false,const Bytes& memo={});
std::optional<Receipt> scan(const OfflineSuite&,const Incoming&,const FundedCoin&);
Bytes encode_address(const Address&);
Address decode_address(const Bytes&);
struct ViewingKey { ~ViewingKey(); Incoming incoming; std::optional<owner::NullifierKey> nk; };
Bytes encode_view(const Incoming&,const owner::NullifierKey* nk=nullptr);
ViewingKey decode_view(const Bytes&);
Bytes encode_shielded_opening(const values::Opening&);
values::Opening decode_shielded_opening(const Bytes&);
}
