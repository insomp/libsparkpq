#pragma once
#include "native.hpp"
#include <optional>

namespace sparkpq::native_bloom::wallet {
// Experimental one-time invoice addresses, not reusable stealth addresses.
// Exported view root and issued public addresses permit scanning, not spending.
using Root=std::array<uint8_t,32>;
struct Address { Seed chain{}, suite{}; Coeffs key; Bytes kem_key; bool reusable{false}; };
// Interactive reusable contact address. Not a noninteractive stealth address.
struct Contact { Seed chain{},suite{}; Bytes kem_key; };
struct Request { Bytes wire; Root response_key{}; Amount amount{}; Seed chain{},suite{}; };
Bytes encode_contact(const Contact&);
Contact decode_contact(const Bytes&);
Request request_invoice(const Contact&,Amount);
Address accept_invoice(const Request&,const Bytes& response);
struct Issued { uint64_t index{}; Address address; };
struct View { Root root{}; Seed chain{}, suite{}; };
struct Received { uint64_t index{}; Coin coin; Opening opening; };
struct PaymentNote { Coin coin; Opening opening; };
struct Recipient { Address address; Amount amount{}; };
inline constexpr uint64_t STEALTH_INDEX=UINT64_MAX;
Root new_root();
std::optional<Received> scan_stealth_view(const Suite&,const View&,const Address&,const Coin&);
Bytes encode_address(const Address&);
Address decode_address(const Bytes&);
PaymentNote pay(const Suite&,const Seed& chain,const Address&,Amount);
class Wallet {
public:
    Wallet(Root master,Seed chain,const Suite&);
    ~Wallet();
    Issued address(uint64_t index) const;
    Address stealth_address()const;
    std::optional<Received> scan_stealth(const Coin&)const;
    Contact contact() const;
    Bytes issue_invoice(const Bytes& request,uint64_t fresh_index)const;
    View view() const;
    std::optional<Received> scan(const Coin&,uint64_t index)const;
    Owned recover(const Received&)const;
    MintPQ mint(const LabPool&,const Seed& funding,Amount funding_value,Amount fee,const std::vector<Recipient>&)const;
    SpendPQ spend(const LabPool&,const std::vector<Received>&,const std::vector<Recipient>&,
                  const std::vector<Payment>& exits,Amount fee,std::size_t cover_start=0,std::size_t cover_count=64)const;
private:
    Suite suite_; Seed chain_; Root spending_, viewing_;
};
// The caller supplies its authenticated issued-address book. Scan is bounded.
// View keys disclose amounts and openings, and may facilitate transaction tracing.
std::vector<Received> scan_view(const Suite&,const View&,const std::vector<Issued>&,
                                const std::vector<Coin>&);
}
