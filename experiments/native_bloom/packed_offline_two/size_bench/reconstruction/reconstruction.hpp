#pragma once
#include "bloom/lrs.h"
namespace bloom {
// Omits one ring polynomial if add is null, otherwise restores the supplied value.
std::vector<uint8_t> tv_wire_lab(const Params&, const std::vector<uint8_t>&,
                                 uint32_t old_marker, uint32_t new_marker, const Poly* add);
bool verify_derived_tv_lab(const PublicParams&, const Ring&, const Seed&,
                           const std::vector<uint8_t>& msg, const Signature& zero_padded, Poly& computed);
}
