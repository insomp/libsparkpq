"""Add one optional, rank-eight negacyclic product relation to the funded BLOOM build.

The gate is batched modulo p after commitments. The signed witness has b = +/-1.
This homogeneous extension of the BLOOM type-2 relation follows the experimental
packed branch. An absent gate leaves every legacy challenge and equation alone.
"""
from pathlib import Path


def apply(dest):
    def edits(file, replacements):
        path = Path(dest) / file
        data = path.read_text()
        for needle, replacement in replacements:
            if data.count(needle) != 1:
                raise RuntimeError(f"Unexpected BLOOM context in {file}: {needle[:60]}")
            data = data.replace(needle, replacement)
        path.write_text(data)

    edits("include/bloom/lrs.h", [
        ("struct PublicParams {", """struct PackedTagGate {
    size_t inputs{}, remainders{};   // first of eight binary polynomials each
    PolyVec matrix;                 // row-major 8 x 16 acting on the ownership witness
    Poly bucket_start{};            // coefficientwise 256 * public tag
    size_t top_correction = size_t(-1); // optional binary high bit masked to the public top bucket
};
struct PublicParams {"""),
        ("    std::vector<LinearConstraint> extra{};",
         "    std::vector<LinearConstraint> extra{};\n    PackedTagGate packed_gate{};"),
    ])
    edits("src/lrs.cpp", [
        ("    uint32_t extra_rhs{};",
         "    uint32_t extra_rhs{};\n    NttPoly packed_weight{};"),
        ("            r.gb = u();", """            r.gb = u();
            if (!pp.packed_gate.matrix.empty()) {
                Poly weight{};
                for (auto& v : weight) v = mul_q(x.uniform_mod(bloom::P), Q2);
                r.packed_weight = to_ntt(sigma(weight));
            }"""),
        ("        PolyVec psel(k + 1);", """        NttPoly packed_equation{};
        if (!pp.packed_gate.matrix.empty()) {
            const auto& gate = pp.packed_gate;
            if (m < 16 || gate.matrix.size() != 8 * 16 ||
                gate.inputs > m - 8 || gate.remainders > m - 8)
                throw std::invalid_argument("packed Module-LWR gate");
            // Sum h_j * ((M * s)_j) - b * rem - b^2 * bucket_start.
            // Q2 in packed_weight projects this identity from R_q into R_p.
            Poly product{}, remainder{};
            for (size_t j = 0; j < 8; ++j) {
                Poly key{};
                for (size_t t = 0; t < 16; ++t)
                    add_to(key, poly_mul(gate.matrix[j * 16 + t], x1[t]));
                add_to(product, poly_mul(x1[gate.inputs + j], key));
                add_to(remainder, poly_scale(x1[gate.remainders + j], 1u << j));
            }
            if (gate.top_correction != size_t(-1)) {
                if (gate.top_correction >= m) throw std::invalid_argument("packed top-bucket witness");
                remainder = poly_sub(remainder, poly_scale(x1[gate.top_correction], 99));
            }
            auto rounded = poly_add(remainder, poly_mul(b, gate.bucket_start));
            packed_equation = to_ntt(poly_sub(product, poly_mul(b, rounded)));
        }
        PolyVec psel(k + 1);"""),
        ("            Poly q2 = poly_scale(pbin, R_.gb);",
         """            Poly q2 = poly_scale(pbin, R_.gb);
            if (!pp.packed_gate.matrix.empty()) {
                NttPoly term{};
                ntt_mul_acc(term, R_.packed_weight, packed_equation);
                add_to(q2, from_ntt(term));
            }"""),
        ("        tr.absorb(90, ext);", """        if (!pp.packed_gate.matrix.empty()) {
            const auto& gate = pp.packed_gate;
            ext.push_back(0x4c);
            u64(gate.inputs); u64(gate.remainders); u64(gate.matrix.size());
            put_polys(ext, gate.matrix); put_polys(ext, PolyVec{gate.bucket_start});
            if (gate.top_correction != size_t(-1)) { ext.push_back(0x54); u64(gate.top_correction); }
        }
        tr.absorb(90, ext);"""),
    ])
