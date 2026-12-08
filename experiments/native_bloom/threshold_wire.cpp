#include "threshold_wire.hpp"
#include "threshold_approval.hpp"

#include <bloom/shake.h>
#include <algorithm>
#include <set>
#include <span>
#include <stdexcept>
#include <string_view>

namespace sparkpq::native_bloom::threshold::wire {
namespace {

constexpr size_t key_coeffs = 2 * bloom::D;
constexpr size_t tag_bytes = key_coeffs / 4;
constexpr size_t max_inputs = 16, max_script = 1024;

void require(bool ok, const char* reason) {
    if (!ok) throw std::invalid_argument(reason);
}

template<class T>
bool nonzero(const T& a) {
    return std::any_of(a.begin(), a.end(), [](auto x) { return x != 0; });
}

struct Writer {
    Bytes data;

    void raw(std::span<const uint8_t> in) { data.insert(data.end(), in.begin(), in.end()); }

    void header(std::string_view magic) { data.insert(data.end(), magic.begin(), magic.end()); }

    void number(uint64_t value, unsigned width) {
        for (unsigned i = 0; i < width; ++i) data.push_back(uint8_t(value >> (8 * i)));
    }

    void field(std::span<const uint8_t> value, size_t max) {
        require(!value.empty() && value.size() <= max, "threshold field size");
        number(value.size(), 4);
        raw(value);
    }

    template<class T>
    void words(const T& coefficients) {
        for (auto x : coefficients) {
            require(x < bloom::P, "noncanonical coefficient");
            number(x, 2);
        }
    }

    void key(const Coeffs& key) {
        require(key.size() == key_coeffs && nonzero(key), "invalid threshold public key");
        words(key);
    }
};

struct Reader {
    std::span<const uint8_t> data;

    std::span<const uint8_t> take(size_t n) {
        require(n <= data.size(), "truncated threshold frame");
        auto a = data.first(n);
        data = data.subspan(n);
        return a;
    }

    void header(std::string_view expected) {
        auto a = take(expected.size());
        require(std::equal(a.begin(), a.end(), expected.begin()), "threshold frame version");
    }

    uint64_t number(unsigned width) {
        auto a = take(width);
        uint64_t value = 0;
        for (unsigned i = 0; i < width; ++i) value |= uint64_t(a[i]) << (8 * i);
        return value;
    }

    Bytes field(size_t max) {
        uint64_t n = number(4);
        require(n != 0 && n <= max, "threshold field size");
        auto a = take(static_cast<size_t>(n));
        return {a.begin(), a.end()};
    }

    Seed seed() {
        Seed out{};
        auto a = take(out.size());
        std::copy(a.begin(), a.end(), out.begin());
        return out;
    }

    template<class T>
    void words(T& coefficients) {
        for (auto& x : coefficients) {
            auto value = number(2);
            require(value < bloom::P, "noncanonical coefficient");
            x = static_cast<uint16_t>(value);
        }
    }

    Coeffs key() {
        Coeffs out(key_coeffs);
        words(out);
        require(nonzero(out), "zero threshold public key");
        return out;
    }

    void end() const { require(data.empty(), "trailing threshold frame bytes"); }
};

Seed digest(const Bytes& bytes) {
    Seed out{};
    bloom::Shake256(bytes).squeeze(out);
    return out;
}

void context_shape(const Context& c) {
    require(nonzero(c.chain) && nonzero(c.previous_root), "threshold chain/root");
    require(c.principal == fixed_principal && c.fee < c.principal, "threshold denomination or fee");
    require(!c.destination.empty() && c.destination.size() <= max_script, "threshold destination");
    require(!c.prevouts.empty() && c.prevouts.size() <= max_inputs, "threshold prevouts");
    std::set<Seed> used;
    for (const auto& id : c.prevouts)
        require(nonzero(id) && used.insert(id).second, "invalid or duplicate threshold prevout");
}

void coin_shape(const FundedCoin& f) {
    require(f.coin.note.size() == envelope_bytes && f.coin.note.front() == 3, "threshold envelope");
    std::set<Coeffs> keys{f.coin.key};
    for (const auto& role : f.roles)
        require(keys.insert(role).second, "duplicate tracking/role key");
}

void spend_fields(Writer& w, const Spend& s) {
    require(s.input.tag.size() == key_coeffs, "threshold nullifier width");
    for (size_t i = 0; i < key_coeffs; i += 4) {
        uint8_t packed = 0;
        for (size_t j = 0; j < 4; ++j) {
            const auto c = s.input.tag[i+j];
            require(c <= 3, "threshold nullifier coefficient");
            packed |= uint8_t(c << (2 * j));
        }
        w.number(packed, 1);
    }
    w.words(s.input.refreshed);
    require(s.auth_keys[0] != s.auth_keys[1], "duplicate approval key");
    for (const auto& key : s.auth_keys) w.key(key);
}

void proofs_shape(const Spend& s) {
    require(!s.input.proof.empty() && s.input.proof.size() <= member_proof_limit,
            "threshold membership proof size");
    for (const auto& a : s.approvals)
        require(!a.empty() && a.size() <= approval_limit, "threshold approval proof size");
}

} // namespace

Seed setup_seed(const Seed& chain) {
    require(nonzero(chain), "threshold chain");
    Writer w;
    w.header("FiroPQ/threshold/funded/setup/v3");
    w.raw(chain);
    return digest(w.data);
}

Opening refresh(const OfflineSuite& suite, Amount principal) {
    require(principal == fixed_principal, "threshold denomination");
    Writer w;
    w.header("FiroPQ/threshold/funded/denomination/v3");
    w.raw(suite.seed());
    w.number(principal, 8);
    return suite.values().blind(principal, digest(w.data));
}

Bytes encode_context(const Context& c) {
    context_shape(c);
    Writer w;
    w.header("T3CT");
    w.raw(c.chain);
    w.raw(c.previous_root);
    w.number(c.prevouts.size(), 1);
    for (const auto& id : c.prevouts) w.raw(id);
    w.number(c.principal, 8);
    w.number(c.fee, 8);
    w.field(c.destination, max_script);
    return std::move(w.data);
}

Context decode_context(const Bytes& bytes) {
    Reader r{bytes};
    r.header("T3CT");
    Context c;
    c.chain = r.seed();
    c.previous_root = r.seed();
    const auto n = r.number(1);
    require(n && n <= max_inputs, "threshold prevouts");
    for (size_t i = 0; i < n; ++i) c.prevouts.push_back(r.seed());
    c.principal = r.number(8);
    c.fee = r.number(8);
    c.destination = r.field(max_script);
    r.end();
    context_shape(c);
    return c;
}

Bytes encode_coin(const FundedCoin& f) {
    coin_shape(f);
    Writer w;
    w.data.reserve(encoded_coin_bytes);
    w.header("T3CN");
    w.key(f.coin.key);
    w.words(f.coin.commitment);
    for (const auto& role : f.roles) w.key(role);
    w.raw(f.coin.note);
    return std::move(w.data);
}

FundedCoin decode_coin(const Bytes& bytes) {
    require(bytes.size() == encoded_coin_bytes, "threshold funded coin length");
    Reader r{bytes};
    r.header("T3CN");
    FundedCoin f;
    f.coin.key = r.key();
    r.words(f.coin.commitment);
    for (auto& role : f.roles) role = r.key();
    auto note = r.take(envelope_bytes);
    f.coin.note.assign(note.begin(), note.end());
    r.end();
    coin_shape(f);
    return f;
}

Bytes encode_spend(const Spend& s) {
    proofs_shape(s);
    Writer w;
    w.header("T3SP");
    spend_fields(w, s);
    w.field(s.input.proof, member_proof_limit);
    for (const auto& proof : s.approvals) w.field(proof, approval_limit);
    return std::move(w.data);
}

Spend decode_spend(const Bytes& bytes) {
    require(bytes.size() <= spend_limit, "threshold spend length");
    Reader r{bytes};
    r.header("T3SP");
    Spend s;
    auto packed = r.take(tag_bytes);
    for (uint8_t p : packed)
        for (unsigned shift = 0; shift < 8; shift += 2) s.input.tag.push_back((p >> shift) & 3);
    r.words(s.input.refreshed);
    for (auto& key : s.auth_keys) key = r.key();
    require(s.auth_keys[0] != s.auth_keys[1], "duplicate approval key");
    s.input.proof = r.field(member_proof_limit);
    for (auto& proof : s.approvals) proof = r.field(approval_limit);
    r.end();
    return s;
}

Seed intent_seed(const OfflineSuite& suite, const Context& c,
                 const std::vector<FundedCoin>& ring, const Spend& s) {
    require(suite.seed() == OfflineSuite::suite_id(setup_seed(c.chain)), "threshold suite mismatch");
    require(!ring.empty() && ring.size() <= max_funded_records, "threshold cover count");
    Writer w;
    w.header("FiroPQ/threshold/funded/spend-intent/v3");
    w.raw(suite.seed());
    w.raw(encode_context(c));
    w.number(ring.size(), 1);
    std::set<Coeffs> keys;
    for (const auto& coin : ring) {
        require(keys.insert(coin.coin.key).second, "duplicate funded tracking key");
        w.raw(encode_coin(coin));
    }
    require(s.input.refreshed == suite.values().commit(refresh(suite, c.principal)),
            "threshold public redemption amount");
    spend_fields(w, s);
    return digest(w.data);
}

Bytes intent(const OfflineSuite& suite, const Context& c,
             const std::vector<FundedCoin>& ring, const Spend& s) {
    auto d = intent_seed(suite, c, ring, s);
    return {d.begin(), d.end()};
}

bool verify(const OfflineSuite& suite, const Context& c,
            const std::vector<FundedCoin>& ring, const Spend& s) {
    try {
        proofs_shape(s);
        auto d = intent_seed(suite, c, ring, s);
        for (size_t i = 0; i < 2; ++i)
            if (!verify_approval(suite, s.auth_keys[i], d, s.approvals[i])) return false;
        return verify_member(suite, ring, s.input, s.auth_keys, Bytes(d.begin(), d.end()));
    } catch (const std::exception&) {
        return false;
    }
}

} // namespace sparkpq::native_bloom::threshold::wire
