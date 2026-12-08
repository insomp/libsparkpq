#!/usr/bin/env python3
"""Opt-in shared challenge hooks in the pinned generated BLOOM backend."""
from pathlib import Path
import sys

source = Path(sys.argv[1]) / "src" / "lrs.cpp"
text = source.read_text()

def replace(old, new):
    global text
    if text.count(old) != 1:
        raise SystemExit("unexpected joint challenge generator context: " + old)
    text = text.replace(old, new)

replace('#include "bloom/lrs.h"', '#include "bloom/lrs.h"\n#include "joint_challenge.hpp"')
replace("tr.challenge(5).squeeze(cseed);",
        "tr.challenge(5).squeeze(cseed);\n        cseed = joint::detail::prover_challenge(cseed);")
# A rejected range commitment precedes the shared exchange; it may be retried
# privately. After the exchange, restart every prover with fresh randomness.
replace("!rej_bimodal(rng, z2, cs2, P.s2, GAMMA2)) continue;",
        "!rej_bimodal(rng, z2, cs2, P.s2, GAMMA2)) { joint::detail::rejected_response(); continue; }")
if "hint_reconstruct(P,r,hints,z2,recovered)" in text:
    replace("if(!hint_reconstruct(P,r,hints,z2,recovered)||recovered!=w)continue;",
            "if(!hint_reconstruct(P,r,hints,z2,recovered)||recovered!=w){ joint::detail::rejected_response(); continue; }")
replace("for (auto v : cseed) bw.bits(v, 8);",
        "if (!joint::detail::signing()) for (auto v : cseed) bw.bits(v, 8);")
replace("for (auto& v : cseed) v = uint8_t(br.bits(8));",
        "if (joint::detail::verifying()) cseed = *joint::detail::active->common;\n"
        "    else for (auto& v : cseed) v = uint8_t(br.bits(8));")
replace("return check == cseed;", "return joint::detail::capture(check, cseed);")
# In compact joint bodies the verifier recovers the second polynomial of
# tv from its existing public quadratic check. All three original hash inputs
# (w, tv[0], tv[1]) are identical. Legacy wire and standalone paths retain it.
replace("bw.polys(tv);",
        "if (joint::detail::compact()) bw.polys(PolyVec{tv[0]}); else bw.polys(tv);")
replace("const PolyVec tv = br.polys(2);",
        "PolyVec tv = br.polys(joint::detail::compact() ? 1 : 2);")
replace("if (poly_sub(C.F(Z1, zm, c), f) != tv[1]) return false;",
        "const Poly expected_tv = poly_sub(C.F(Z1, zm, c), f);\n"
        "    if (joint::detail::compact()) tv.push_back(expected_tv);\n"
        "    else if (expected_tv != tv[1]) return false;")
source.write_text(text)
