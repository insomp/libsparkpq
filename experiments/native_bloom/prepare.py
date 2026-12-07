#!/usr/bin/env python3
"""Build-local experimental BLOOM extension. Does not publish upstream source."""
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys

PIN = "dc348a1d8eacd739b6afbba37bd535acd6138988aba8d5c23d03d01aaa0073d5"
# The source API uses SHA-256 object IDs; ordinary GitHub Actions checkout
# may expose a SHA-1 mirror revision. Pin exact reviewed source bytes instead.
# A branch moving to different source content will fail closed.
source = pathlib.Path(sys.argv[1]).resolve()
if subprocess.check_output(["git","-C",str(source),"status","--porcelain"],text=True).strip():
    raise SystemExit("dirty upstream BLOOM checkout")
pins = json.loads((pathlib.Path(__file__).parent / "upstream-sha256.json").read_text())
for name, expected in pins.items():
    path = source / name
    if not path.is_file() or path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=expected:
        raise SystemExit("wrong pinned BLOOM source bytes: "+name)
for directory in ("include","src","tests","bench"):
    for path in (source / directory).rglob("*"):
        if path.is_symlink() or (path.is_file() and path.relative_to(source).as_posix() not in pins):
            raise SystemExit("unexpected upstream build input: "+str(path))
print("Verified all 11 upstream build inputs against reviewed source SHA256 manifest")
if sys.argv[2] == "--check":
    raise SystemExit(0)
dest = pathlib.Path(sys.argv[2]).resolve()
dest.mkdir(parents=True,exist_ok=True)
for name in ("include/bloom/arith.h","include/bloom/lrs.h","include/bloom/shake.h","src/arith.cpp","src/lrs.cpp","src/shake.cpp"):
    target=dest/name
    target.parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(source/name,target)

def edit(name,replacements):
    p=dest/name
    s=p.read_text()
    for a,b in replacements:
        if s.count(a)!=1:
            raise SystemExit("unexpected source context: "+name+" "+a[:100])
        s=s.replace(a,b)
    p.write_text(s)

edit("include/bloom/lrs.h",[
    ("struct PublicParams {", """// Experimental public linear constraints on signed binary witness coefficients.
struct LinearConstraint {
    std::vector<std::pair<std::size_t,uint16_t>> terms;
    uint16_t rhs{};
};
struct PublicParams {"""),
    ("#include <vector>","#include <vector>\n#include <utility>"),
    ("std::vector<NttPoly> Ah, Bh, A1h, A2h, Bmh; // the same matrices in the NTT domain",
     """std::vector<NttPoly> Ah, Bh, A1h, A2h, Bmh; // the same matrices in the NTT domain
    bool experimental = false;
    std::vector<LinearConstraint> extra{};""")
])
# Generalize the first fold for augmented columns; retain upstream fast kernel for <=128.
edit("src/arith.cpp",[
    ("    int16_t lo[MAXLEN], hi[MAXLEN];", """    if (len > MAXLEN) {
        for (std::size_t i = 0; i < rows; ++i) {
            int64_t sum = 0;
            for (std::size_t j = 0; j < len; ++j)
                sum += int64_t(ph[i * len + j]) * col[j];
            const int64_t v = sum % int64_t(P);
            out[i * stride] = uint16_t(v < 0 ? v + P : v);
        }
        return;
    }
    int16_t lo[MAXLEN], hi[MAXLEN];""")
])
edit("src/lrs.cpp",[
    ("    NttPoly stau, sgk;        // last level: sigma(T_k^T gamma), sigma(gamma)            (S5)",
     """    NttPoly stau, sgk;        // last level: sigma(T_k^T gamma), sigma(gamma)            (S5)
    std::vector<NttPoly> extra_coeff;
    uint32_t extra_rhs{};"""),
    ("            for (std::size_t i = 0; i < P.n; i++) r.spsi.push_back(to_ntt(sigma(lift(&psi[i * D]))));",
     """            for (std::size_t i = 0; i < P.n; i++) r.spsi.push_back(to_ntt(sigma(lift(&psi[i * D]))));
            // Extra coefficient relations sampled AFTER the witness commitment.
            // Each gamma row enforces a random combination modulo p, lifted by q2.
            if (pp.experimental && !pp.extra.empty()) {
                std::vector<uint16_t> a(m1 * D, 0);
                uint64_t rhs = 0;
                for (const auto& eq : pp.extra) {
                    const uint16_t g = up();
                    rhs = (rhs + uint64_t(g) * eq.rhs) % bloom::P;
                    for (const auto& [index, coefficient] : eq.terms) {
                        if (index >= m1 * D || coefficient >= bloom::P)
                            throw std::invalid_argument("extra constraint");
                        a[index] = uint16_t((uint64_t(a[index]) + uint64_t(g) * coefficient) % bloom::P);
                    }
                }
                r.extra_rhs = mul_q(uint32_t(rhs), Q2);
                for (std::size_t i = 0; i < m1; ++i)
                    r.extra_coeff.push_back(to_ntt(sigma(lift(&a[i * D]))));
            }"""),
    ("            Poly l1 = poly_sub(poly_sub(from_ntt(al), from_ntt(an)), poly_scale(b, R_.rhob));",
     """            for (std::size_t i = 0; i < R_.extra_coeff.size(); ++i)
                ntt_mul_acc(al, R_.extra_coeff[i], X1[i]);
            Poly l1 = poly_sub(poly_sub(from_ntt(al), from_ntt(an)), poly_scale(b, R_.rhob));
            l1 = poly_sub(l1, poly_scale(b, R_.extra_rhs));"""),
    ("    tr.absorb(0, in);\n    return tr;",
     """    tr.absorb(0, in);
    if (pp.experimental) {
        // Separate protocol domain. Bind custom matrices and all equations
        // before any prover commitment/challenge. Derived matrices use fixed
        // setup seed and pinned dimensions; no prover-supplied parameters.
        std::vector<uint8_t> ext = {'P','Q','-','V','A','L','U','E',1};
        auto u64 = [&](uint64_t v) { for (unsigned i=0;i<8;++i) ext.push_back(uint8_t(v>>(8*i))); };
        for (auto v : {P.n,P.nB,P.m,P.ncm,P.m1,P.m2}) u64(v);
        for (const auto* mat : {&pp.A,&pp.B,&pp.A1,&pp.A2,&pp.Bm}) {
            u64(mat->size()); put_polys(ext,*mat);
        }
        u64(pp.extra.size());
        for (const auto& eq : pp.extra) {
            u64(eq.rhs); u64(eq.terms.size());
            for (const auto& [i,c] : eq.terms) { u64(i); u64(c); }
        }
        tr.absorb(90, ext);
    }
    return tr;""")
])
