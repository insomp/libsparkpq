#include "threshold_approval.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <string_view>

namespace sparkpq::native_bloom::threshold {
namespace {
constexpr size_t rows = 2;
constexpr size_t proof_limit = 128 * 1024;
constexpr std::string_view setup_label = "FiroPQ/private-quorum/approval/setup/v1";
constexpr std::string_view nonce_label = "FiroPQ/private-quorum/approval/nonce/v1";

bool valid_key(const Coeffs& key) {
    return key.size() == rows * bloom::D
        && std::all_of(key.begin(), key.end(), [](auto c) { return c < bloom::P; })
        && std::any_of(key.begin(), key.end(), [](auto c) { return c != 0; });
}

bloom::PublicParams parameters(const OfflineSuite& suite) {
    auto params = bloom::make_params(1, 0, true);
    params.n = rows;
    params.nB = 0;
    params.m = OFFLINE_KEY;
    params.m1 = OFFLINE_KEY + 1;
    params.s1 = 1.2 * 140 * std::sqrt(double(params.m * bloom::D + 1));
    params.s3 = std::sqrt(337.0 * (params.m * bloom::D + 2));

    Bytes context(setup_label.begin(), setup_label.end());
    context.insert(context.end(), suite.seed().begin(), suite.seed().end());
    Seed domain{};
    bloom::Shake256(context).squeeze(domain);
    auto pp = bloom::setup(params, domain);
    pp.experimental = true;
    const auto& base = suite.master_matrix();
    const auto& mask = suite.mask_matrix();
    for (size_t row = 0; row < rows; ++row) {
        auto start = pp.A.begin() + row * OFFLINE_KEY;
        std::copy_n(base.begin() + row * OFFLINE_BASE, OFFLINE_BASE, start);
        std::copy_n(mask.begin() + row * OFFLINE_MASK, OFFLINE_MASK, start + OFFLINE_BASE);
    }
    pp.Ah = bloom::to_ntt(pp.A);
    return pp;
}

bloom::Ring approval_ring(const Coeffs& key) {
    // A repeated public column turns the membership backend into a single-key
    // binary-preimage proof; the funded anonymity set is in the outer proof.
    bloom::Ring ring{rows * bloom::D, {}};
    ring.coeffs.reserve(bloom::D * key.size());
    for (size_t i = 0; i < bloom::D; ++i)
        ring.coeffs.insert(ring.coeffs.end(), key.begin(), key.end());
    return ring;
}

template<class Range>
void erase_secret(Range& bytes) {
    volatile uint8_t* p = bytes.data();
    for (size_t i = 0; i < bytes.size(); ++i) p[i] = 0;
}

template<class Range>
struct Wipe {
    Range& value;
    ~Wipe() { erase_secret(value); }
};

// Bind caller randomness to this device's secret, the authorization context,
// and the key randomizer. Accidental reuse of caller entropy across digests
// should never cause the native prover to reuse its masks.
Seed signing_coins(const OfflineSuite& suite, const bloom::SecretKey& master,
                   const Seed& mask_seed, const Seed& digest, const Seed& randomness) {
    Bytes frame;
    frame.reserve(nonce_label.size() + 4 * Seed{}.size() + master.s.size());
    Wipe wipe{frame};
    frame.insert(frame.end(), nonce_label.begin(), nonce_label.end());
    for (const auto* field : {&suite.seed(), &mask_seed, &digest, &randomness})
        frame.insert(frame.end(), field->begin(), field->end());
    frame.insert(frame.end(), master.s.begin(), master.s.end());
    Seed out{};
    bloom::Shake256(frame).squeeze(out);
    return out;
}
}

Bytes approve(const OfflineSuite& suite, const bloom::SecretKey& signer_master,
              const Seed& mask_seed, const Coeffs& expected_key,
              const Seed& spend_digest, const Seed& signer_randomness) {
    if (!valid_key(expected_key)) throw std::invalid_argument("invalid authorization key");
    auto witness = suite.spend_key(signer_master, mask_seed);
    Wipe erase_witness{witness.s};
    if (suite.public_key(witness) != expected_key)
        throw std::invalid_argument("authorization key does not match this signer and mask");
    auto pp = parameters(suite);
    auto ring = approval_ring(expected_key);
    Bytes msg(spend_digest.begin(), spend_digest.end());
    auto coins = signing_coins(suite, signer_master, mask_seed, spend_digest, signer_randomness);
    Wipe erase_coins{coins};
    auto sig = bloom::sign(pp, ring, bloom::ring_digest(ring), 0, witness, msg, coins);
    if (!sig.tag.empty() || sig.proof.empty() || sig.proof.size() > proof_limit)
        throw std::runtime_error("unexpected authorization proof format");
    return std::move(sig.proof);
}

bool verify_approval(const OfflineSuite& suite, const Coeffs& expected_key,
                     const Seed& spend_digest, const Bytes& proof) {
    if (!valid_key(expected_key) || proof.empty() || proof.size() > proof_limit)
        return false;
    try {
        auto pp = parameters(suite);
        auto ring = approval_ring(expected_key);
        Bytes msg(spend_digest.begin(), spend_digest.end());
        return bloom::verify(pp, ring, bloom::ring_digest(ring), msg, {{}, proof});
    } catch (const std::exception&) {
        return false;
    }
}
} // namespace sparkpq::native_bloom::threshold
