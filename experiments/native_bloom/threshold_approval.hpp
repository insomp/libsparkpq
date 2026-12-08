#pragma once

#include "offline.hpp"

namespace sparkpq::native_bloom::threshold {

// One signer's authorization under a freshly diversified public key. The caller
// holds the signer master secret locally and supplies independent private entropy.
// The spend digest must authenticate the complete spend intent and both authorized
// keys. Funding policy membership and distinct signer roles are verified separately.
Bytes approve(const OfflineSuite& suite, const bloom::SecretKey& signer_master,
              const Seed& mask_seed, const Coeffs& expected_key,
              const Seed& spend_digest, const Seed& signer_randomness);

bool verify_approval(const OfflineSuite& suite, const Coeffs& expected_key,
                     const Seed& spend_digest, const Bytes& proof);

} // namespace sparkpq::native_bloom::threshold
