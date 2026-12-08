#include "packed_wire.hpp"
#include <iostream>
#include <stdexcept>

namespace n = sparkpq::native_bloom;
namespace legacy = n::threshold::wire;
namespace packed = n::threshold::packed_wire;
namespace {
void check(bool ok, const char* error) {
    if (!ok) throw std::runtime_error(error);
}
template<class F>
void rejected(F parse, const char* error) {
    try { parse(); } catch (const std::invalid_argument&) { return; }
    throw std::runtime_error(error);
}
}

int main() try {
    packed::Context c;
    c.chain[0] = 1;
    c.previous_root[0] = 2;
    c.prevouts = {c.chain};
    c.principal = packed::fixed_principal;
    c.fee = 10000;
    c.destination = {0x51};
    check(packed::setup_seed(c.chain) != legacy::setup_seed(c.chain), "overlapping setup");
    const auto ctx = packed::encode_context(c);
    check(packed::encode_context(packed::decode_context(ctx)) == ctx, "context roundtrip");
    rejected([&] { legacy::decode_context(ctx); }, "accepted packed context as legacy");
    rejected([&] { packed::decode_context(legacy::encode_context(c)); }, "accepted legacy context as packed");
    packed::Spend s;
    s.input.tag.assign(bloom::D, 255);
    for (size_t i = 0; i < s.auth_keys.size(); ++i) s.auth_keys[i].assign(2 * bloom::D, i + 1);
    std::array<n::Bytes,3> bodies{n::Bytes{1,2},n::Bytes{3},n::Bytes{4}};
    s.input.proof = packed::encode_proof(c.chain, bodies);
    auto b = packed::encode_spend(s);
    const auto roundtrip = packed::decode_spend(b);
    check(packed::encode_spend(roundtrip) == b, "spend roundtrip");
    check(packed::decode_proof(roundtrip.input.proof).bodies == bodies, "response order");
    rejected([&] { legacy::decode_spend(b); }, "accepted joint spend as legacy");
    s.version = 2;
    rejected([&] { packed::encode_spend(s); }, "accepted mismatched proof profile");
    s.input.proof = packed::encode_proof(c.chain, bodies, 2);
    check(packed::decode_spend(packed::encode_spend(s)).version == 2, "lost proof profile");
    auto unknown = s.input.proof;
    unknown[3] = '3';
    rejected([&] { packed::decode_proof(unknown); }, "unsupported proof profile");
    b.push_back(0);
    rejected([&] { packed::decode_spend(b); }, "trailing spend bytes");
    auto p = s.input.proof;
    p.resize(p.size() - 1);
    rejected([&] { packed::decode_proof(p); }, "truncated device response");
    p = s.input.proof;
    p.push_back(0);
    rejected([&] { packed::decode_proof(p); }, "trailing proof bytes");
    s.input.tag[0] = 256;
    rejected([&] { packed::encode_spend(s); }, "noncanonical tag");
    std::cout << "PASS packed framing, canonical joint response blocks and protocol separation\n";
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
