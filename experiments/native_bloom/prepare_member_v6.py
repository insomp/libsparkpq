"""Eight signed unrestricted BDLOP messages carry the selected full-field Hc rows.

Commit the messages before recursion; bind their openings into both the public
membership rows and the quadratic nullifier equation. The original row layout,
transcript and challenge sizes are preserved when the opt-in parameter is off.
"""
from pathlib import Path


def prepare(dest):
    def edit(file, before, after, expected=1):
        f = Path(dest) / file
        data = f.read_text()
        if data.count(before) != expected:
            raise RuntimeError(f"Unexpected v6 context in {file}: {before[:70]}")
        f.write_text(data.replace(before, after))

    hdr = "include/bloom/lrs.h"
    cpp = "src/lrs.cpp"
    edit(hdr, "    std::size_t N() const", "    bool uniform_nullifier = false;\n    std::size_t N() const")
    edit(hdr, "    PackedTagGate packed_gate{};", """    PackedTagGate packed_gate{};
    struct UniformNullifierGate {
        size_t key{}, remainders{}, first_field_row{};
        Poly bucket_start{};
    } uniform_gate{};""")
    edit(hdr, "struct SecretKey { std::vector<uint8_t> s; };",
         "struct SecretKey { std::vector<uint8_t> s; PolyVec field_messages{}; };")

    edit(cpp, "    std::size_t sign() const", """    bool uniform_nullifier = false;
    std::size_t fields() const { return uniform_nullifier ? 8 : 0; }
    std::size_t field(std::size_t j) const { return 1 + k + NY + NG + j; }
    std::size_t sign() const""")
    edit(cpp, "return 1 + k + NY + NG; }", "return 1 + k + NY + NG + fields(); }")
    edit(cpp, "rows{pp_.prm.k}", "rows{pp_.prm.k,pp_.prm.uniform_nullifier}")
    edit(cpp, "Rows{prm.k}.total()", "Rows{prm.k,prm.uniform_nullifier}.total()")
    edit(cpp, "const Rows rw{k};", "const Rows rw{k,P.uniform_nullifier};", 2)
    edit(cpp, "P.nB + NG, Q", "P.nB + NG + size_t(P.uniform_nullifier), Q")
    edit(cpp, "const std::vector<NttPoly> X1 = to_ntt(x1), XM = to_ntt(xm), As = to_ntt(matvec(pp.Ah, P.n, m, x1.data()));",
         """const auto X1 = to_ntt(x1), XM = to_ntt(xm);
        auto images = matvec(pp.Ah, P.n, m, x1.data());
        for (std::size_t j = 0; j < rows.fields(); ++j)
            add_to(images.at(pp.uniform_gate.first_field_row+j), xm[rows.field(j)]);
        const auto As = to_ntt(images);""")
    edit(cpp, "        NttPoly fq{}, fl{}, fk{};", """        NttPoly fq{}, fl{}, fk{};
        if (P.uniform_nullifier) {
            const auto& gate = pp.uniform_gate;
            Poly product{}, remainder{};
            for (std::size_t j=0;j<8;++j)
                add_to(product,poly_mul(xm[rows.field(j)], x1.at(gate.key+j)));
            // The 11 binary digits with final weight 534 span exactly [0,1557].
            for (std::size_t j=0;j<11;++j)
                add_to(remainder,poly_scale(x1.at(gate.remainders+j),j==10 ? 534 : (1u<<j)));
            const auto bucket = poly_add(remainder,poly_mul(b,gate.bucket_start));
            const auto equation = poly_sub(product,poly_mul(b,bucket));
            ntt_mul_acc(fq,mu[P.nB+NG],to_ntt(poly_scale(equation,Q2)));
        }""")
    edit(cpp, "        tr.absorb(90, ext);", """        if (P.uniform_nullifier) {
            ext.push_back(0x6e);
            u64(8); u64(1558); u64(534);
            u64(pp.uniform_gate.key); u64(pp.uniform_gate.remainders);
            u64(pp.uniform_gate.first_field_row);
            put_polys(ext,PolyVec{pp.uniform_gate.bucket_start});
        }
        tr.absorb(90, ext);""")
    edit(cpp, "    const PolyVec s = secret_polys(sk);\n    Signature sig;",
         """    if (sk.s.size()!=m*D || sk.field_messages.size()!=rw.fields())
        throw std::invalid_argument("incorrect signer witness dimensions");
    for (const auto& a : sk.field_messages) for (auto x : a)
        if (x>=bloom::P) throw std::invalid_argument("noncanonical selected field");
    const PolyVec s = secret_polys(sk);
    Signature sig;""")
    edit(cpp, "        tr.absorb(10, tA);", """        for (std::size_t j=0;j<rw.fields();++j) {
            xm[rw.field(j)]=poly_scale(sk.field_messages[j],b);
            tb_ty.push_back(poly_add(Bs2[rw.field(j)],xm[rw.field(j)]));
        }
        tr.absorb(10, tA);""")
    edit(cpp, "tb_ty = br.polys(1 + NY)", "tb_ty = br.polys(1 + NY + rw.fields())")
    edit(cpp, "    zm[rw.sign()] = open(rw.sign(), tb_ty[0]);",
         """    zm[rw.sign()] = open(rw.sign(), tb_ty[0]);
    for (std::size_t j=0;j<rw.fields();++j)
        zm[rw.field(j)] = open(rw.field(j), tb_ty[1+NY+j]);""")
