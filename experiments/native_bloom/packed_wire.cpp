#include "packed_wire.hpp"
#include "joint_challenge.hpp"
#include "threshold_approval.hpp"
#include "threshold_framing.hpp"
#include "threshold_packed.hpp"
#include <set>

namespace sparkpq::native_bloom::threshold::packed_wire {
using namespace framing;

Seed setup_seed(const Seed& chain) {
    require(nonzero(chain), "packed threshold chain");
    Writer w;
    w.header("FiroPQ/packed-2of3/setup/v1");
    w.raw(chain);
    return digest(w.data);
}

Opening refresh(const OfflineSuite& suite, Amount principal) {
    // The public refresh is already bound to the suite-specific setup seed.
    return wire::refresh(suite, principal);
}

Bytes encode_context(const Context& c) { return context_frame(c, "T4CT"); }
Context decode_context(const Bytes& b) { return read_context(b, "T4CT"); }
Bytes encode_coin(const FundedCoin& c) { return coin_frame(c, "T4CN"); }
FundedCoin decode_coin(const Bytes& b) { return read_coin(b, "T4CN"); }

Bytes tag_bytes(const Coeffs& tag) {
    require(tag.size() == bloom::D, "packed tag width");
    Bytes out;
    out.reserve(tag.size());
    for (auto x : tag) {
        require(x <= 255, "packed tag coefficient");
        out.push_back(uint8_t(x));
    }
    return out;
}

Coeffs unpack_tag(const Bytes& bytes) {
    require(bytes.size() == bloom::D, "packed tag width");
    return {bytes.begin(), bytes.end()};
}

namespace {
void fields(Writer& w, const Spend& s) {
    w.raw(tag_bytes(s.input.tag));
    w.words(s.input.refreshed);
    require(s.auth_keys[0] != s.auth_keys[1], "duplicate packed signer");
    for (const auto& key : s.auth_keys) w.key(key);
}
constexpr std::array<size_t, 3> limits{member_proof_limit, wire::approval_limit, wire::approval_limit};
}

Bytes encode_proof(const Seed& shared, const std::array<Bytes, 3>& bodies, unsigned version) {
    require(version == 1 || version == 2, "unknown joint proof version");
    Writer w;
    w.header(version == 1 ? "JFS1" : "JFS2");
    w.raw(shared);
    for (size_t i = 0; i < bodies.size(); ++i) w.field(bodies[i], limits[i]);
    return std::move(w.data);
}

Proof decode_proof(const Bytes& bytes) {
    require(bytes.size() <= joint_proof_limit, "joint proof length");
    Reader r{bytes};
    r.header("JFS");
    Proof p;
    const auto suffix = r.number(1);
    require(suffix == '1' || suffix == '2', "unknown joint proof version");
    p.version = unsigned(suffix - '0');
    p.shared = r.seed();
    for (size_t i = 0; i < p.bodies.size(); ++i) p.bodies[i] = r.field(limits[i]);
    r.end();
    return p;
}

Bytes encode_spend(const Spend& s) {
    require(decode_proof(s.input.proof).version == s.version, "joint proof version mismatch");
    Writer w;
    w.header("T4SP");
    fields(w, s);
    w.field(s.input.proof, joint_proof_limit);
    return std::move(w.data);
}

Spend decode_spend(const Bytes& bytes) {
    require(bytes.size() <= spend_limit, "packed spend length");
    Reader r{bytes};
    r.header("T4SP");
    Spend s;
    const auto tag = r.take(bloom::D);
    s.input.tag.assign(tag.begin(), tag.end());
    r.words(s.input.refreshed);
    for (auto& key : s.auth_keys) key = r.key();
    require(s.auth_keys[0] != s.auth_keys[1], "duplicate packed signer");
    s.input.proof = r.field(joint_proof_limit);
    r.end();
    s.version = decode_proof(s.input.proof).version;
    return s;
}

Seed intent_seed(const OfflineSuite& suite, const Context& c,
                 const std::vector<FundedCoin>& ring, const Spend& s, unsigned k, bool synthetic) {
    require(k <= 7 && (!synthetic || k > 0), "packed benchmark recursion");
    require(suite.seed() == OfflineSuite::suite_id(setup_seed(c.chain)), "packed suite mismatch");
    require(!ring.empty() && ring.size() <= max_funded_records, "packed funded count");
    Writer w;
    require(s.version == 1 || s.version == 2, "unknown joint proof version");
    w.header(s.version == 1 ? "FiroPQ/packed-2of3/spend-intent/v1" : "FiroPQ/packed-2of3/spend-intent/v2");
    if (k) {
        w.header(synthetic ? "/benchmark-distinct-synthetic-role-columns/v1" : "/benchmark-periodic-role-columns/v1");
        w.number(k, 1);
    }
    w.raw(suite.seed());
    w.raw(packed_wire::encode_context(c));
    w.number(ring.size(), 1);
    std::set<Coeffs> keys;
    for (const auto& record : ring) {
        require(keys.insert(record.coin.key).second, "duplicate packed funded key");
        w.raw(packed_wire::encode_coin(record));
    }
    require(s.input.refreshed == suite.values().commit(packed_wire::refresh(suite, c.principal)),
            "packed redemption commitment");
    fields(w, s);
    return digest(w.data);
}

bool verify_benchmark(const OfflineSuite& suite, const Context& ctx,
                      const std::vector<FundedCoin>& cover, const Spend& s, unsigned k, bool synthetic) {
    try {
        const auto intent = intent_seed(suite, ctx, cover, s, k, synthetic);
        const auto proof = decode_proof(s.input.proof);
        require(proof.version == s.version, "joint proof version mismatch");
        const bool optimized = s.version == 2;
        return bloom::joint::verify(intent, proof.shared, [&](size_t slot) {
            if (slot)
                return verify_approval(suite, s.auth_keys[slot - 1], intent, proof.bodies[slot]);
            Input membership{s.input.tag, s.input.refreshed, proof.bodies[0]};
            return packed::verify_member(suite, cover, membership, s.auth_keys,
                                         Bytes(intent.begin(), intent.end()), k, synthetic, optimized);
        }, optimized);
    } catch (const std::exception&) {
        return false;
    }
}

bool verify(const OfflineSuite& suite, const Context& ctx,
            const std::vector<FundedCoin>& cover, const Spend& s) {
    return verify_benchmark(suite, ctx, cover, s, 0);
}
}
