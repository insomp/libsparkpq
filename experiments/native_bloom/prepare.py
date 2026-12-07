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

# Consensus-facing arithmetic experiment: compare exact integer quantities,
# not a libm approximation. This is not a constant-time prover.
p = dest / "src/lrs.cpp"
s = p.read_text()
s = s.replace("#include <algorithm>", "#include <algorithm>\n#include <boost/multiprecision/cpp_int.hpp>", 1)
start = s.index("        double v[D], logscale = 0;")
end = s.index("\n    }\n}", start)
s = s[:start] + """        using boost::multiprecision::cpp_int;
        std::array<cpp_int,D> v{};
        for (std::size_t i=0;i<D;++i) v[i]=c[i];
        for (unsigned sq=0;sq<6;++sq) {
            std::array<cpp_int,D> w{};
            for(std::size_t i=0;i<D;++i) for(std::size_t j=0;j<D;++j) {
                if(i+j<D) w[i+j]+=v[i]*v[j]; else w[i+j-D]-=v[i]*v[j];
            }
            v=std::move(w);
        }
        cpp_int l1=0, limit=1;
        for(const auto& a:v) l1 += a<0 ? -a : a;
        for(unsigned i=0;i<64;++i) limit*=140;
        if(l1>0 && l1<=limit) return poly_of(c);""" + s[end:]
s = s.replace("double norm2(const std::vector<int64_t>& v) { double s = 0; for (auto x : v) s += double(x) * x; return s; }",
"""using Exact = boost::multiprecision::cpp_int;
Exact norm2(const std::vector<int64_t>& v) { Exact s=0; for(auto x:v) s+=Exact(x)*x; return s; }
std::pair<Exact,Exact> width2(const Params& p,unsigned which) {
    if(which==1) return {Exact(36)*140*140*(p.m*D+p.k+1),25};
    if(which==2) return {Exact(36)*140*140*p.m2*D,25};
    return {Exact(337)*(p.m*D+p.k+2),1};
}
int exact_rice(const Params& p,unsigned which) {
    auto [a,b]=width2(p,which);
    int k=0; while(a>=4*b){b*=4;++k;} return k;
}""",1)
for i in (1,2,3):
    s=s.replace("rice_k(P.s"+str(i)+")","exact_rice(P,"+str(i)+")")
old="""    if (norm2(z1) > P.s1 * P.s1 * 2 * double(m1 * D)) return false;
    if (norm2(z2) > P.s2 * P.s2 * 2 * double(m2 * D)) return false;
    if (norm2(z3) > TBOUND * TBOUND * double(RP) * P.s3 * P.s3) return false;"""
new="""    const auto [a1,b1]=width2(P,1); const auto [a2,b2]=width2(P,2); const auto [a3,b3]=width2(P,3);
    if (norm2(z1)*b1 > a1*2*m1*D) return false;
    if (norm2(z2)*b2 > a2*2*m2*D) return false;
    if (norm2(z3)*b3*625 > a3*1681*RP) return false;"""
assert s.count(old)==1
s=s.replace(old,new)
# Exact encoding of randomness words; bound pathological prover retries.
old="    std::memcpy(&v, b, 8);"
assert s.count(old)==1
s=s.replace(old,"    v=0; for(unsigned i=0;i<8;++i) v|=uint64_t(b[i])<<(8*i);")
old="        if (stats) stats->attempts = attempt;"
assert s.count(old)==1
s=s.replace(old,"        if(attempt>4096) throw std::runtime_error(\"research prover retry limit\");\n"+old)
p.write_text(s)

# Byte-identical streaming digest of packed ring coefficients, no 8-GiB temporary
# serialization buffer. Existing constructor and SHAKE128 output are unchanged.
edit("include/bloom/shake.h",[
    ("    void squeeze(std::span<uint8_t> out);",
     "    Shake128(std::span<const uint8_t> prefix, std::span<const uint16_t> words);\n    void squeeze(std::span<uint8_t> out);")
])
edit("src/shake.cpp",[
    ("void Shake128::squeeze(std::span<uint8_t> out) {",
     """Shake128::Shake128(std::span<const uint8_t> prefix, std::span<const uint16_t> words) {
    std::size_t i=0;
    auto absorb=[&](uint8_t v){xor_byte(s,i++,v);if(i==RATE){keccak_f(s);i=0;}};
    for(auto b:prefix)absorb(b);
    for(auto w:words){absorb(uint8_t(w));absorb(uint8_t(w>>8));}
    xor_byte(s,i,0x1f);xor_byte(s,RATE-1,0x80);
}
void Shake128::squeeze(std::span<uint8_t> out) {""")
])
edit("src/lrs.cpp",[
    ("""    std::vector<uint8_t> in = {'r', 'i', 'n', 'g'};
    in.reserve(4 + ring.coeffs.size() * 2);
    for (auto c : ring.coeffs) { in.push_back(uint8_t(c)); in.push_back(uint8_t(c >> 8)); }
    Seed d;
    Shake128(in).squeeze(d);""",
     """    const std::array<uint8_t,4> prefix{'r','i','n','g'};
    Seed d;
    Shake128(prefix,ring.coeffs).squeeze(d);""")
])

# Exact SIMD kernels, selected explicitly at runtime. Default is original reference.
edit("src/arith.cpp",[
    ("#include <thread>", """#include <thread>
#include <chrono>
#include <stdexcept>
#include <string_view>
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#endif"""),
    ("std::vector<int16_t> centre(std::span<const uint16_t> phi) {",
     (pathlib.Path(__file__).parent / "fold_simd.inc").read_text() +
     "\nstd::vector<int16_t> centre(std::span<const uint16_t> phi) {"),
    ("void set_fold_threads(unsigned n) { fold_threads = n ? n : 1; }", """void set_fold_threads(unsigned n) { fold_threads = n ? n : 1; }
bool set_fold_backend(std::string_view name) {
    if(name=="reference"){fast_dots=nullptr;fold_backend_name="reference";return true;}
#if defined(SPARKPQ_X86_FOLD)
    __builtin_cpu_init();
    if((name=="auto"||name=="avx512") && __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512bw")){
        fast_dots=dots_avx512;fold_backend_name="avx512";return true;
    }
    if((name=="auto"||name=="avx2") && __builtin_cpu_supports("avx2")){
        fast_dots=dots_avx2;fold_backend_name="avx2";return true;
    }
#endif
    if(name=="auto"){fast_dots=nullptr;fold_backend_name="reference";return true;}
    return false;
}
const char* get_fold_backend(){return fold_backend_name;}
void reset_fold_profile(){fold_elapsed_ns=0;}
uint64_t fold_profile_ns(){return fold_elapsed_ns;}"""),
    ("dots(ph.data(), rows, len, &cols[c * len], &out[c], ncols);",
     "dots_dispatch(ph.data(), rows, len, &cols[c * len], &out[c], ncols);"),
    ("dots(ph.data(), L, len, &cols[(a * M + r) * len], &out[r * L * DT + a], DT);",
     "dots_dispatch(ph.data(), L, len, &cols[(a * M + r) * len], &out[r * L * DT + a], DT);"),
    ("    constexpr std::size_t L = 8, DT = 8;\n    const std::size_t M = cols.size() / len / DT;",
     "    const auto started=std::chrono::steady_clock::now();\n    constexpr std::size_t L = 8, DT = 8;\n    const std::size_t M = cols.size() / len / DT;"),
    ("    return out;\n}\n\n} // namespace bloom", """    fold_elapsed_ns+=uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now()-started).count());
    return out;
}

} // namespace bloom""")
])
edit("include/bloom/arith.h",[
    ("#include <vector>", "#include <vector>\n#include <string_view>"),
    ("void set_fold_threads(unsigned n);", """// Lab-only global settings; set before launching work, never concurrently.
bool set_fold_backend(std::string_view name);
const char* get_fold_backend();
void reset_fold_profile();
uint64_t fold_profile_ns();
void set_fold_threads(unsigned n);""")
])

# Lossless alternate wire encoding for response vectors. It is only a laboratory
# transcode around the existing proof; the original verifier still checks it.
edit("src/lrs.cpp",[
    ("int rice_k(double s) { return int(std::floor(std::log2(s))); }",
     "int rice_k(double s) { return int(std::floor(std::log2(s))); }\n"+
     (pathlib.Path(__file__).parent/"response_codec.inc").read_text()),
    ("    return check == cseed;\n}\n\n} // namespace bloom", """    return check == cseed;
}
std::vector<uint8_t> pack_response_lab(const Params& p,const std::vector<uint8_t>& proof){
    auto a=parse_response(p,proof);BitWriter bw;
    bw.bits(0x31435042,32);prefix_copy(bw,proof,a.prefix);
    ans_put(bw,p,1,a.z1);ans_put(bw,p,2,a.z2);return bw.out;
}
std::vector<uint8_t> unpack_response_lab(const Params& p,const std::vector<uint8_t>& packed){
    codec_check(!packed.empty()&&packed.size()<=131072);BitReader br{packed};
    codec_check(br.bits(32)==0x31435042);auto prefix=prefix_bits(br,p)-32;
    auto z1=ans_get(br,p,1,p.m1*D),z2=ans_get(br,p,2,p.m2*D);codec_finish(br);
    BitWriter bw;for(std::size_t i=32;i<32+prefix;++i)bw.bit((packed[i/8]>>(i%8))&1);
    bw.rice_vec(z1,exact_rice(p,1));bw.rice_vec(z2,exact_rice(p,2));
    codec_check(bw.out.size()<=131072&&pack_response_lab(p,bw.out)==packed);return bw.out;
}
std::array<std::size_t,3> proof_bits_lab(const Params& p,const std::vector<uint8_t>& proof){
    auto a=parse_response(p,proof);return {a.prefix,a.z1bits,a.z2bits};
}
} // namespace bloom""")
])
edit("include/bloom/lrs.h",[
    ("struct SignStats {", """// Laboratory-only lossless response encoding, no proof-system change.
std::vector<uint8_t> pack_response_lab(const Params&,const std::vector<uint8_t>&);
std::vector<uint8_t> unpack_response_lab(const Params&,const std::vector<uint8_t>&);
std::array<std::size_t,3> proof_bits_lab(const Params&,const std::vector<uint8_t>&);
struct SignStats {""")
])

# Structured ABDLOP + rounding/hints (separate experimental proof format).
edit("include/bloom/lrs.h",[
    ("    bool experimental = false;", "    bool experimental = false;\n    bool hinted_lab = false;"),
    ("struct SignStats {", "void enable_hints_lab(PublicParams&);\nstruct SignStats {")
])
edit("src/lrs.cpp",[
    ("// ---------- the proved statement (S1)-(S5) after batching ----------",
     (pathlib.Path(__file__).parent/"hint_commitment.inc").read_text()+"\n// ---------- the proved statement (S1)-(S5) after batching ----------"),
    ("static PolyVec secret_polys(const SecretKey& sk) {", """void enable_hints_lab(PublicParams& pp){
    if(!pp.experimental||pp.prm.m2<=pp.prm.ncm)throw std::invalid_argument("hinted parameters");
    const auto n=pp.prm.ncm,m=pp.prm.m2;
    for(size_t i=0;i<n;++i)for(size_t j=0;j<n;++j){
        auto& a=pp.A2[i*m+(m-n)+j];a={};if(i==j)a[0]=1;
    }
    for(size_t i=0;i<pp.Bm.size()/m;++i)for(size_t j=m-n;j<m;++j)pp.Bm[i*m+j]={};
    pp.A2h=to_ntt(pp.A2);pp.Bmh=to_ntt(pp.Bm);pp.hinted_lab=true;
}
static PolyVec secret_polys(const SecretKey& sk) {"""),
    ("        tr.absorb(90, ext);","        if(pp.hinted_lab)ext.push_back(0x48);\n        tr.absorb(90, ext);"),
    ("        for (std::size_t i = 0; i < P.ncm; i++) add_to(tA[i], A2s2[i]);",
     "        for (std::size_t i = 0; i < P.ncm; i++) add_to(tA[i], A2s2[i]);\n        if(pp.hinted_lab)tA=ta_round(tA);"),
    ("        tr.absorb(15, w);","        if(pp.hinted_lab)w=w_round(w);\n        tr.absorb(15, w);"),
    ("        BitWriter bw;\n        bw.polys(tA);", """        std::vector<int64_t> hints;
        if(pp.hinted_lab){
            z2.resize((m2-P.ncm)*D);
            auto padded=z2;padded.resize(m2*D,0);
            auto r=hint_residual(pp,polys_of(z1),polys_of(padded),c,tA);
            for(size_t i=0;i<P.ncm;++i)for(size_t j=0;j<D;++j)hints.push_back(hint_delta(w[i][j],w_hi(r[i][j])));
            PolyVec recovered;
            if(!hint_reconstruct(P,r,hints,z2,recovered)||recovered!=w)continue;
        }
        BitWriter bw;
        if(pp.hinted_lab){for(auto& p:tA)for(auto x:p)bw.bits(x,32-HINT_DROP);}
        else bw.polys(tA);"""),
    ("        bw.rice_vec(z2, exact_rice(P,2));\n        sig.proof", "        bw.rice_vec(z2, exact_rice(P,2));\n        if(pp.hinted_lab)bw.rice_vec(hints,1);\n        sig.proof"),
    ("    const PolyVec tA = br.polys(P.ncm), tb_ty = br.polys(1 + NY);", """    PolyVec tA;
    if(pp.hinted_lab){
        tA.resize(P.ncm);
        for(auto& p:tA)for(auto& x:p){x=uint32_t(br.bits(32-HINT_DROP));if(x>ta_hi(Q-1))return false;}
    }else tA=br.polys(P.ncm);
    const PolyVec tb_ty=br.polys(1+NY);"""),
    ("    const auto z1 = br.rice_vec(m1 * D, exact_rice(P,1)), z2 = br.rice_vec(m2 * D, exact_rice(P,2));",
     """    const auto z1=br.rice_vec(m1*D,exact_rice(P,1));
    auto z2=br.rice_vec((pp.hinted_lab?m2-P.ncm:m2)*D,exact_rice(P,2));
    std::vector<int64_t> hints;
    if(pp.hinted_lab)hints=br.rice_vec(P.ncm*D,1);"""),
    ("    if (norm2(z2)*b2 > a2*2*m2*D) return false;",
     "    if (!pp.hinted_lab&&norm2(z2)*b2 > a2*2*m2*D) return false;\n    if(pp.hinted_lab){const Exact b=hinted_bound(P);if(norm2(z2)>b*b)return false;}"),
    ("    const PolyVec Z1 = polys_of(z1), Z2 = polys_of(z2);",
     "    auto padded=z2;if(pp.hinted_lab)padded.resize(m2*D,0);\n    const PolyVec Z1=polys_of(z1), Z2=polys_of(padded);"),
    ("    PolyVec w = matvec(pp.A1h, P.ncm, m1, Z1.data());\n    const PolyVec A2z2 = matvec(pp.A2h, P.ncm, m2, Z2.data());\n    for (std::size_t i = 0; i < P.ncm; i++) w[i] = poly_sub(poly_add(w[i], A2z2[i]), poly_mul(c, tA[i]));",
     """    PolyVec w;
    if(pp.hinted_lab){
        auto r=hint_residual(pp,Z1,Z2,c,tA);
        if(!hint_reconstruct(P,r,hints,z2,w))return false;
    }else{
        w=matvec(pp.A1h,P.ncm,m1,Z1.data());
        const PolyVec A2z2=matvec(pp.A2h,P.ncm,m2,Z2.data());
        for(size_t i=0;i<P.ncm;++i)w[i]=poly_sub(poly_add(w[i],A2z2[i]),poly_mul(c,tA[i]));
    }""")
])

# Extract transmitted, already-masked public response vectors from the hinted
# deterministic laboratory fixture. No secret wallet witness is exported.
edit("include/bloom/lrs.h",[
    ("#include <array>", "#include <array>\n#include <iosfwd>"),
    ("void enable_hints_lab(PublicParams&);", """void enable_hints_lab(PublicParams&);
void export_hinted_response_lab(const Params&,const std::vector<uint8_t>&,std::ostream&);""")
])
edit("src/lrs.cpp",[
    ("#include <algorithm>", "#include <algorithm>\n#include <ostream>"),
    ("std::array<std::size_t,3> proof_bits_lab(const Params& p,const std::vector<uint8_t>& proof){",
     """void export_hinted_response_lab(const Params& p,const std::vector<uint8_t>& proof,std::ostream& out){
    codec_check(!proof.empty()&&proof.size()<=131072&&p.m2>p.ncm);
    BitReader br{proof};
    for(size_t i=0;i<p.ncm*D;++i)codec_check(br.bits(32-HINT_DROP)<=ta_hi(Q-1));
    (void)br.polys(1+NY);(void)br.rice_vec(RP,exact_rice(p,3));
    (void)br.polys(p.k);(void)br.polys(NG);
    for(size_t i=0;i<NG*(D-2);++i)codec_check(br.bits(32)<Q);
    (void)br.polys(2);for(unsigned i=0;i<32;++i)(void)br.bits(8);
    codec_check(br.ok);const auto prefix=br.pos;
    auto z1=br.rice_vec(p.m1*D,exact_rice(p,1));const auto b1=br.pos-prefix;
    auto z2=br.rice_vec((p.m2-p.ncm)*D,exact_rice(p,2));const auto b2=br.pos-prefix-b1;
    auto hints=br.rice_vec(p.ncm*D,1);const auto bh=br.pos-prefix-b1-b2;
    codec_finish(br);
    out<<z1.size()<<' '<<z2.size()<<' '<<hints.size()<<' '<<prefix<<' '<<b1<<' '<<b2<<' '<<bh<<'\\n';
    for(const auto* v:{&z1,&z2,&hints}){for(auto x:*v)out<<x<<' ';out<<'\\n';}
    codec_check(bool(out));
}
std::array<std::size_t,3> proof_bits_lab(const Params& p,const std::vector<uint8_t>& proof){""")
])

# Virtual amount polynomials: R_Q-linear substitution, no coefficient projection.
edit("include/bloom/lrs.h",[
    ("struct PublicParams {", """struct DerivedBinary {
    std::vector<std::pair<std::size_t,Poly>> terms;
    Poly constant{};
};
struct PublicParams {"""),
    ("    bool hinted_lab = false;", "    bool hinted_lab = false;\n    std::vector<DerivedBinary> derived{};"),
    ("void enable_hints_lab(PublicParams&);", """void enable_hints_lab(PublicParams&);
std::vector<uint8_t> pack_hinted_lab(const Params&,const std::vector<uint8_t>&);
std::vector<uint8_t> unpack_hinted_lab(const Params&,const std::vector<uint8_t>&);""")
])
edit("src/lrs.cpp",[
    ("    uint32_t extra_rhs{};", "    uint32_t extra_rhs{};\n    std::vector<uint32_t> derived_gamma;"),
    ("            r.gb = u();","            r.gb = u();\n            for(size_t i=0;i<pp.derived.size();++i)r.derived_gamma.push_back(u());"),
    ("        PolyVec psel(k + 1);", """        PolyVec virtual_binary;
        for(const auto& d:pp.derived){
            Poly v=poly_mul(d.constant,b);
            for(const auto& [j,a]:d.terms){
                if(j>=P.m)throw std::invalid_argument("derived witness index");
                add_to(v,poly_mul(a,x1[j]));
            }
            // Exact same homogeneous binary test as original witness
            // (the global sign constraint is already included in pbin).
            virtual_binary.push_back(poly_mul(sigma(poly_add(v,half)),poly_add(v,halfm)));
        }
        PolyVec psel(k + 1);"""),
    ("            Poly q2 = poly_scale(pbin, R_.gb);",
     "            Poly q2 = poly_scale(pbin, R_.gb);\n            for(size_t i=0;i<virtual_binary.size();++i)add_to(q2,poly_scale(virtual_binary[i],R_.derived_gamma[i]));"),
    ("        if(pp.hinted_lab)ext.push_back(0x48);", """        if(pp.hinted_lab)ext.push_back(0x48);
        if(!pp.derived.empty()){
            ext.push_back(0x44);u64(pp.derived.size());
            for(const auto& d:pp.derived){put_polys(ext,PolyVec{d.constant});u64(d.terms.size());
                for(const auto& [i,a]:d.terms){u64(i);put_polys(ext,PolyVec{a});}}
        }"""),
    ("void export_hinted_response_lab(const Params& p,const std::vector<uint8_t>& proof,std::ostream& out){",
     """namespace {
struct HintedParts {size_t prefix;std::vector<int64_t> z1,z2,hints;};
size_t hinted_prefix(BitReader& br,const Params& p){
    for(size_t i=0;i<p.ncm*D;++i)codec_check(br.bits(32-HINT_DROP)<=ta_hi(Q-1));
    (void)br.polys(1+NY);(void)br.rice_vec(RP,exact_rice(p,3));(void)br.polys(p.k);(void)br.polys(NG);
    for(size_t i=0;i<NG*(D-2);++i)codec_check(br.bits(32)<Q);
    (void)br.polys(2);for(unsigned i=0;i<32;++i)(void)br.bits(8);
    codec_check(br.ok);return br.pos;
}
HintedParts hinted_parse(const Params& p,const std::vector<uint8_t>& proof){
    codec_check(!proof.empty()&&proof.size()<=131072&&p.m2>p.ncm);
    BitReader br{proof};HintedParts a;a.prefix=hinted_prefix(br,p);
    a.z1=br.rice_vec(p.m1*D,exact_rice(p,1));a.z2=br.rice_vec((p.m2-p.ncm)*D,exact_rice(p,2));
    a.hints=br.rice_vec(p.ncm*D,1);codec_finish(br);
    for(auto h:a.hints)codec_check(h>=-16&&h<=16);
    return a;
}
}
std::vector<uint8_t> pack_hinted_lab(const Params& p,const std::vector<uint8_t>& proof){
    auto a=hinted_parse(p,proof);BitWriter bw;bw.bits(0x31484e41,32);prefix_copy(bw,proof,a.prefix);
    ans_put(bw,p,1,a.z1);ans_put(bw,p,2,a.z2);bw.rice_vec(a.hints,1);return bw.out;
}
std::vector<uint8_t> unpack_hinted_lab(const Params& p,const std::vector<uint8_t>& packed){
    codec_check(!packed.empty()&&packed.size()<=131072&&p.m2>p.ncm);BitReader br{packed};
    codec_check(br.bits(32)==0x31484e41);auto prefix=hinted_prefix(br,p)-32;
    auto z1=ans_get(br,p,1,p.m1*D),z2=ans_get(br,p,2,(p.m2-p.ncm)*D);
    auto h=br.rice_vec(p.ncm*D,1);codec_finish(br);
    BitWriter bw;for(size_t i=32;i<32+prefix;++i)bw.bit((packed[i/8]>>(i%8))&1);
    bw.rice_vec(z1,exact_rice(p,1));bw.rice_vec(z2,exact_rice(p,2));bw.rice_vec(h,1);
    codec_check(bw.out.size()<=131072&&pack_hinted_lab(p,bw.out)==packed);return bw.out;
}
void export_hinted_response_lab(const Params& p,const std::vector<uint8_t>& proof,std::ostream& out){""")
])

# Bounded-norm witness sweep. This is a new experimental relation, not a
# parameter change in any wallet, LabPool or existing proof configuration.
edit("include/bloom/lrs.h",[
    ("    double s1, s2, s3;", "    uint64_t witness_norm2_lab=0;\n    double s1, s2, s3;"),
    ("struct PublicParams {", """struct NormGroupLab {std::size_t first{},count{};uint64_t squared{};};
struct PublicParams {"""),
    ("    std::vector<DerivedBinary> derived{};", "    std::vector<DerivedBinary> derived{};\n    std::vector<NormGroupLab> norm_groups_lab{};")
])
edit("src/lrs.cpp",[
    ("    if(which==1) return {Exact(36)*140*140*(p.m*D+p.k+1),25};",
     """    const uint64_t n=p.witness_norm2_lab?p.witness_norm2_lab:p.m*D+p.k+1;
    if(which==1) return {Exact(36)*140*140*n,25};"""),
    ("    return {Exact(337)*(p.m*D+p.k+2),1};","    return {Exact(337)*(n+1),1};"),
    ("    std::vector<uint32_t> derived_gamma;","    std::vector<uint32_t> derived_gamma,norm_gamma_lab;"),
    ("            for(size_t i=0;i<pp.derived.size();++i)r.derived_gamma.push_back(u());",
     "            for(size_t i=0;i<pp.derived.size();++i)r.derived_gamma.push_back(u());\n            for(size_t i=0;i<pp.norm_groups_lab.size();++i)r.norm_gamma_lab.push_back(u());"),
    ("        for (std::size_t i = 0; i < m1; i++)\n            ntt_mul_acc(acc, to_ntt(sigma(poly_add(x1[i], half))), to_ntt(poly_add(x1[i], halfm)));",
     """        std::vector<bool> short_group(m1,false);
        for(const auto& g:pp.norm_groups_lab){
            if(g.count==0||g.first>=m||g.count>m-g.first)throw std::invalid_argument("norm group");
            for(size_t j=g.first;j<g.first+g.count;++j){
                if(short_group[j])throw std::invalid_argument("overlap");short_group[j]=true;
            }
        }
        for(std::size_t i=0;i<m1;++i)if(!short_group[i])
            ntt_mul_acc(acc,to_ntt(sigma(poly_add(x1[i],half))),to_ntt(poly_add(x1[i],halfm)));
        // Constant term of sigma(x)*x is squared Euclidean norm. Trace
        // constraints enforce it modulo Q, not an exact alphabet predicate.
        PolyVec norm_rel;
        for(const auto& g:pp.norm_groups_lab){
            NttPoly a{};
            for(size_t j=g.first;j<g.first+g.count;++j)ntt_mul_acc(a,to_ntt(sigma(x1[j])),to_ntt(x1[j]));
            norm_rel.push_back(poly_sub(from_ntt(a),poly_scale(poly_mul(sigma(b),b),uint32_t(g.squared%Q))));
        }"""),
    ("            for(size_t i=0;i<virtual_binary.size();++i)add_to(q2,poly_scale(virtual_binary[i],R_.derived_gamma[i]));",
     """            for(size_t i=0;i<virtual_binary.size();++i)add_to(q2,poly_scale(virtual_binary[i],R_.derived_gamma[i]));
            for(size_t i=0;i<norm_rel.size();++i)add_to(q2,poly_scale(norm_rel[i],R_.norm_gamma_lab[i]));"""),
    ("        tr.absorb(90, ext);", """        if(!pp.norm_groups_lab.empty()){
            ext.push_back(0x4e);u64(P.witness_norm2_lab);u64(pp.norm_groups_lab.size());
            for(const auto& g:pp.norm_groups_lab){u64(g.first);u64(g.count);u64(g.squared);}
        }
        tr.absorb(90, ext);"""),
    ("    const PolyVec s = secret_polys(sk);", """    PolyVec s=secret_polys(sk);
    if(!pp.norm_groups_lab.empty()){
        if(!pp.experimental||sk.s.size()!=m*D||!P.witness_norm2_lab)throw std::invalid_argument("short witness");
        std::vector<bool> short_group(m,false);
        for(const auto& g:pp.norm_groups_lab){
            if(!g.count||g.first>=m||g.count>m-g.first)throw std::invalid_argument("norm group");
            uint64_t norm=0;
            for(size_t j=g.first;j<g.first+g.count;++j){
                if(short_group[j])throw std::invalid_argument("overlap");short_group[j]=true;
                for(size_t i=0;i<D;++i){
                    int64_t v=sk.s[j*D+i];if(v>=128)v-=256;
                    norm+=uint64_t(v*v);s[j][i]=from_int(v);
                }
            }
            if(norm!=g.squared)throw std::invalid_argument("short witness norm");
        }
        for(size_t j=0;j<m;++j)if(!short_group[j])for(auto x:s[j])if(x>1)throw std::invalid_argument("nonbinary witness");
    }""")
])

# Anisotropic z1 experiment: a single weighted Gaussian rejection test,
# not independent rejection on each block. Integer verification of ellipsoid.
edit("include/bloom/lrs.h",[
    ("    uint64_t witness_norm2_lab=0;","    uint64_t witness_norm2_lab=0;\n    std::vector<uint64_t> response_weights_lab{};")
])
edit("src/lrs.cpp",[
    ("int rice_k(double s) { return int(std::floor(std::log2(s))); }",
     """int rice_k(double s) { return int(std::floor(std::log2(s))); }
Params weight_params(const Params& p,size_t i){
    if(p.response_weights_lab.empty())return p;
    if(p.response_weights_lab.size()!=p.m1||i>=p.m1||!p.response_weights_lab[i])throw std::invalid_argument("response weights");
    Params q=p;q.witness_norm2_lab=p.m1*p.response_weights_lab[i];q.response_weights_lab.clear();return q;
}
int z1_rice(const Params& p,size_t i){return exact_rice(weight_params(p,i),1);}
double z1_sigma(const Params& p,size_t i){
    if(p.response_weights_lab.empty())return p.s1;
    return GAMMA1*ETA*std::sqrt(double(p.m1*p.response_weights_lab.at(i)));
}
void write_z1(BitWriter& bw,const Params& p,const std::vector<int64_t>& z){
    if(p.response_weights_lab.empty()){bw.rice_vec(z,exact_rice(p,1));return;}
    for(size_t i=0;i<p.m1;++i)for(size_t j=0;j<D;++j)bw.rice(z.at(i*D+j),z1_rice(p,i));
}
std::vector<int64_t> read_z1(BitReader& br,const Params& p){
    if(p.response_weights_lab.empty())return br.rice_vec(p.m1*D,exact_rice(p,1));
    std::vector<int64_t> z(p.m1*D);for(size_t i=0;i<p.m1;++i)for(size_t j=0;j<D;++j)z[i*D+j]=br.rice(z1_rice(p,i));return z;
}
bool z1_rejection(Shake128& rng,const Params& p,const std::vector<int64_t>& z,const std::vector<int64_t>& v){
    if(p.response_weights_lab.empty())return rej_bimodal(rng,z,v,p.s1,GAMMA1);
    double vv=0,zv=0;
    for(size_t i=0;i<p.m1;++i){
        const auto s=z1_sigma(p,i);
        for(size_t j=0;j<D;++j){const auto t=i*D+j;vv+=double(v[t])*v[t]/(s*s);zv+=double(z[t])*v[t]/(s*s);}
    }
    const double cap=1/(GAMMA1*GAMMA1);
    if(vv>cap*(1+1e-10))throw std::runtime_error("weighted challenge norm bound");
    const double a=std::exp((vv-cap)/2)/std::cosh(zv);
    return u01(rng)<=a;
}
bool z1_weighted_bound(const Params& p,const std::vector<int64_t>& z){
    if(p.response_weights_lab.empty()){auto [a,b]=width2(p,1);return norm2(z)*b<=a*2*p.m1*D;}
    if(p.response_weights_lab.size()!=p.m1||z.size()!=p.m1*D)return false;
    auto weights=p.response_weights_lab;std::sort(weights.begin(),weights.end());weights.erase(std::unique(weights.begin(),weights.end()),weights.end());
    Exact common=1;for(auto w:weights){if(!w)return false;common*=w;}
    Exact n=0;
    for(size_t i=0;i<p.m1;++i){Exact v=0;for(size_t j=0;j<D;++j){auto x=z[i*D+j];v+=Exact(x)*x;}n+=v*(common/p.response_weights_lab[i]);}
    return n*25<=common*36*140*140*p.m1*2*p.m1*D;
}"""),
    ("        for (auto& v : y1v) v = gauss(rng, P.s1);",
     "        for(size_t i=0;i<y1v.size();++i)y1v[i]=gauss(rng,z1_sigma(P,i/D));"),
    ("!rej_bimodal(rng, z1, cs1, P.s1, GAMMA1)", "!z1_rejection(rng,P,z1,cs1)"),
    ("        bw.rice_vec(z1, exact_rice(P,1));","        write_z1(bw,P,z1);"),
    ("    const auto z1=br.rice_vec(m1*D,exact_rice(P,1));","    const auto z1=read_z1(br,P);"),
    ("    if (norm2(z1)*b1 > a1*2*m1*D) return false;","    if(!z1_weighted_bound(P,z1))return false;"),
    ("        tr.absorb(90, ext);", """        if(!P.response_weights_lab.empty()){
            ext.push_back(0x57);u64(P.response_weights_lab.size());
            for(auto a:P.response_weights_lab)u64(a);
        }
        tr.absorb(90, ext);"""),
    ("struct HintedParts {size_t prefix;std::vector<int64_t> z1,z2,hints;};",
     """struct HintedParts {size_t prefix;std::vector<int64_t> z1,z2,hints;};
void ans_z1_put(BitWriter& bw,const Params& p,const std::vector<int64_t>& v){
    if(p.response_weights_lab.empty()){ans_put(bw,p,1,v);return;}
    for(size_t i=0;i<p.m1;){
        size_t j=i+1;while(j<p.m1&&p.response_weights_lab[j]==p.response_weights_lab[i])++j;
        auto q=weight_params(p,i);ans_put(bw,q,1,std::vector<int64_t>(v.begin()+i*D,v.begin()+j*D));i=j;
    }
}
std::vector<int64_t> ans_z1_get(BitReader& br,const Params& p){
    if(p.response_weights_lab.empty())return ans_get(br,p,1,p.m1*D);
    std::vector<int64_t> v;v.reserve(p.m1*D);
    for(size_t i=0;i<p.m1;){
        size_t j=i+1;while(j<p.m1&&p.response_weights_lab[j]==p.response_weights_lab[i])++j;
        auto q=weight_params(p,i);auto a=ans_get(br,q,1,(j-i)*D);v.insert(v.end(),a.begin(),a.end());i=j;
    }return v;
}"""),
    ("    a.z1=br.rice_vec(p.m1*D,exact_rice(p,1));a.z2=", "    a.z1=read_z1(br,p);a.z2="),
    ("    ans_put(bw,p,1,a.z1);ans_put(bw,p,2,a.z2);bw.rice_vec(a.hints,1);return bw.out;",
     "    ans_z1_put(bw,p,a.z1);ans_put(bw,p,2,a.z2);bw.rice_vec(a.hints,1);return bw.out;"),
    ("    auto z1=ans_get(br,p,1,p.m1*D),z2=ans_get(br,p,2,(p.m2-p.ncm)*D);",
     "    auto z1=ans_z1_get(br,p),z2=ans_get(br,p,2,(p.m2-p.ncm)*D);"),
    ("    bw.rice_vec(z1,exact_rice(p,1));bw.rice_vec(z2,exact_rice(p,2));bw.rice_vec(h,1);",
     "    write_z1(bw,p,z1);bw.rice_vec(z2,exact_rice(p,2));bw.rice_vec(h,1);"),
    ("    auto z1=br.rice_vec(p.m1*D,exact_rice(p,1));const auto b1=br.pos-prefix;",
     "    auto z1=read_z1(br,p);const auto b1=br.pos-prefix;")
])

# Native quadratic hidden-branch gate over R_p. Laboratory circuit component.
# Signed scalar selector and ring-linear factors commute with the symmetric
# polynomial challenge. This does NOT implement a complete PRF.
edit("include/bloom/lrs.h",[
    ("struct PublicParams {", """struct BranchGateLab {
    size_t selector{};
    std::vector<std::pair<size_t,Poly>> left,delta,out;
    Poly public_value{};
};
struct PublicParams {"""),
    ("    std::vector<NormGroupLab> norm_groups_lab{};", "    std::vector<NormGroupLab> norm_groups_lab{};\n    std::vector<BranchGateLab> branch_gates_lab{};")
])
edit("src/lrs.cpp",[
    ("    std::vector<uint32_t> derived_gamma,norm_gamma_lab;", "    std::vector<uint32_t> derived_gamma,norm_gamma_lab;\n    std::vector<NttPoly> branch_gamma_lab;"),
    ("            for(size_t i=0;i<pp.norm_groups_lab.size();++i)r.norm_gamma_lab.push_back(u());",
     """            for(size_t i=0;i<pp.norm_groups_lab.size();++i)r.norm_gamma_lab.push_back(u());
            for(size_t i=0;i<pp.branch_gates_lab.size();++i){
                Poly a{};for(auto& v:a)v=mul_q(x.uniform_mod(bloom::P),Q2);
                r.branch_gamma_lab.push_back(to_ntt(sigma(a)));
            }"""),
    ("        PolyVec psel(k + 1);", """        PolyVec branch_rel;
        for(const auto& g:pp.branch_gates_lab){
            if(g.selector>=m)throw std::invalid_argument("gate selector");
            auto eval=[&](const auto& terms){Poly v{};for(const auto& [j,a]:terms){
                if(j>=m)throw std::invalid_argument("gate witness index");add_to(v,poly_mul(a,x1[j]));
            }return v;};
            // At signed witness (b=+/-1), this is L0 + e*(L1-L0)
            // - out - public. At masked response it is homogeneous of degree 2.
            auto v=poly_add(poly_mul(x1[g.selector],eval(g.delta)),
                poly_mul(b,poly_sub(poly_sub(eval(g.left),eval(g.out)),poly_mul(b,g.public_value))));
            branch_rel.push_back(v);
        }
        PolyVec psel(k + 1);"""),
    ("            for(size_t i=0;i<norm_rel.size();++i)add_to(q2,poly_scale(norm_rel[i],R_.norm_gamma_lab[i]));",
     """            for(size_t i=0;i<norm_rel.size();++i)add_to(q2,poly_scale(norm_rel[i],R_.norm_gamma_lab[i]));
            NttPoly branch_acc{};
            for(size_t i=0;i<branch_rel.size();++i)ntt_mul_acc(branch_acc,R_.branch_gamma_lab[i],to_ntt(branch_rel[i]));
            if(!branch_rel.empty())add_to(q2,from_ntt(branch_acc));"""),
    ("        tr.absorb(90, ext);", """        if(!pp.branch_gates_lab.empty()){
            ext.push_back(0x47);u64(pp.branch_gates_lab.size());
            for(const auto& g:pp.branch_gates_lab){
                u64(g.selector);put_polys(ext,PolyVec{g.public_value});
                for(const auto* t:{&g.left,&g.delta,&g.out}){
                    u64(t->size());for(const auto& [j,a]:*t){u64(j);put_polys(ext,PolyVec{a});}
                }
            }
        }
        tr.absorb(90, ext);""")
])

# Arbitrary ring intermediate states in BDLOP message rows. They are not
# short witnesses and must not be used as selectors or amount range bits.
edit("include/bloom/lrs.h",[
    ("    uint64_t witness_norm2_lab=0;", "    uint64_t witness_norm2_lab=0;\n    size_t gate_states_lab=0;"),
    ("SignStats* stats = nullptr);","SignStats* stats = nullptr, const PolyVec* gate_states = nullptr);")
])
edit("src/lrs.cpp",[
    ("    std::size_t k;\n    std::size_t sign()", "    std::size_t k, states=0;\n    std::size_t sign()"),
    ("    std::size_t msg() const { return 1 + k + NY + NG; }",
     "    std::size_t state(size_t j) const { return 1+k+NY+NG+j; }\n    std::size_t msg() const { return 1 + k + NY + NG + states; }"),
    ("rows{pp_.prm.k}", "rows{pp_.prm.k,pp_.prm.gate_states_lab}"),
    ("Rows{prm.k}.total()", "Rows{prm.k,prm.gate_states_lab}.total()"),
    ("const Seed& rnd, SignStats* stats) {","const Seed& rnd, SignStats* stats,const PolyVec* gate_states) {"),
    ("    Shake128 rng = xof(rnd, \"sign\");", """    if(P.gate_states_lab>64|| (P.gate_states_lab&&(!pp.experimental||!gate_states||gate_states->size()!=P.gate_states_lab))||
       (!P.gate_states_lab&&gate_states&&!gate_states->empty()))throw std::invalid_argument("gate state shape");
    if(gate_states)for(const auto& a:*gate_states)for(auto v:a)if(v>=bloom::P)throw std::invalid_argument("gate state representative");
    Shake128 rng = xof(rnd, "sign");"""),
    ("        xm[rw.sign()] = const_poly(b);", """        xm[rw.sign()] = const_poly(b);
        for(size_t j=0;j<P.gate_states_lab;++j)xm[rw.state(j)]=poly_scale(gate_states->at(j),b);"""),
    ("        tr.absorb(11, tb_ty);", """        for(size_t j=0;j<P.gate_states_lab;++j)tb_ty.push_back(poly_add(Bs2[rw.state(j)],xm[rw.state(j)]));
        tr.absorb(11, tb_ty);"""),
    ("    const PolyVec tb_ty=br.polys(1+NY);", """    if(P.gate_states_lab>64|| (P.gate_states_lab&&!pp.experimental))return false;
    const PolyVec tb_ty=br.polys(1+NY+P.gate_states_lab);"""),
    ("    for (std::size_t t = 0; t < NY; t++) zm[rw.y(t)] = open(rw.y(t), tb_ty[1 + t]);",
     """    for (std::size_t t = 0; t < NY; t++) zm[rw.y(t)] = open(rw.y(t), tb_ty[1 + t]);
    for(size_t j=0;j<P.gate_states_lab;++j)zm[rw.state(j)]=open(rw.state(j),tb_ty[1+NY+j]);"""),
    ("                if(j>=m)throw std::invalid_argument(\"gate witness index\");add_to(v,poly_mul(a,x1[j]));",
     """                if(j<m)add_to(v,poly_mul(a,x1[j]));
                else if(j-m<P.gate_states_lab)add_to(v,poly_mul(a,xm[rows.state(j-m)]));
                else throw std::invalid_argument("gate witness index");"""),
    ("        tr.absorb(90, ext);", """        if(P.gate_states_lab){ext.push_back(0x53);u64(P.gate_states_lab);}
        tr.absorb(90, ext);""")
])
# Both sign and verify construct the same extended row layout; both hinted
# parsers and the generic codec preserve the added commitment bytes.
p=dest/"src/lrs.cpp"
s=p.read_text()
assert s.count("const Rows rw{k};")==2
s=s.replace("const Rows rw{k};","const Rows rw{k,P.gate_states_lab};")
assert s.count("(void)br.polys(1+NY);")==3
s=s.replace("(void)br.polys(1+NY);","(void)br.polys(1+NY+p.gate_states_lab);")
p.write_text(s)

# Membership-bound public-coin input and full ring product. Research only.
edit("include/bloom/lrs.h",[
    ("    std::vector<BranchGateLab> branch_gates_lab{};",
     "    std::vector<BranchGateLab> branch_gates_lab{};\n    std::vector<std::pair<size_t,size_t>> member_state_rows_lab{};")
])
edit("src/lrs.cpp",[
    ("        const std::vector<NttPoly> X1 = to_ntt(x1), XM = to_ntt(xm), As = to_ntt(matvec(pp.Ah, P.n, m, x1.data()));",
     """        const std::vector<NttPoly> X1=to_ntt(x1), XM=to_ntt(xm);
        auto member=matvec(pp.Ah,P.n,m,x1.data());
        for(const auto& [row,j]:pp.member_state_rows_lab){
            if(row>=P.n||j>=P.gate_states_lab)throw std::invalid_argument("membership state row");
            add_to(member[row],xm[rows.state(j)]);
        }
        const auto As=to_ntt(member);"""),
    ("            if(g.selector>=m)throw std::invalid_argument(\"gate selector\");",
     """            if(g.selector>=m&&g.selector-m>=P.gate_states_lab)throw std::invalid_argument("gate factor");
            const auto& factor=g.selector<m?x1[g.selector]:xm[rows.state(g.selector-m)];"""),
    ("auto v=poly_add(poly_mul(x1[g.selector],eval(g.delta)),",
     "auto v=poly_add(poly_mul(factor,eval(g.delta)),"),
    ("        tr.absorb(90, ext);", """        if(!pp.member_state_rows_lab.empty()){
            ext.push_back(0x4d);u64(pp.member_state_rows_lab.size());
            for(const auto& [row,j]:pp.member_state_rows_lab){u64(row);u64(j);}
        }
        tr.absorb(90, ext);""")
])

# Sum-of-products gate. No additional key or product message commitments.
edit("include/bloom/lrs.h",[
    ("    Poly public_value{};\n};\nstruct PublicParams {",
     """    Poly public_value{};
    std::vector<std::pair<size_t,std::vector<std::pair<size_t,Poly>>>> products_lab{};
};
struct PublicParams {""")
])
edit("src/lrs.cpp",[
    ("            branch_rel.push_back(v);",
     """            for(const auto& [index,terms]:g.products_lab){
                if(index>=m&&index-m>=P.gate_states_lab)throw std::invalid_argument("product factor");
                const auto& a=index<m?x1[index]:xm[rows.state(index-m)];
                add_to(v,poly_mul(a,eval(terms)));
            }
            branch_rel.push_back(v);"""),
    ("        if(!pp.member_state_rows_lab.empty()){",
     """        bool extended_products=false;
        for(const auto& g:pp.branch_gates_lab)extended_products|=!g.products_lab.empty();
        if(extended_products){
            ext.push_back(0x50);u64(pp.branch_gates_lab.size());
            for(const auto& g:pp.branch_gates_lab){
                u64(g.products_lab.size());
                for(const auto& [index,terms]:g.products_lab){
                    u64(index);u64(terms.size());
                    for(const auto& [j,a]:terms){u64(j);put_polys(ext,PolyVec{a});}
                }
            }
        }
        if(!pp.member_state_rows_lab.empty()){""")
])

# Implicit augmented ring: retain canonical base columns, derive extra
# coefficients through a deterministic, thread-safe suite-specific function.
# The transcript still hashes the exact fully expanded byte stream.
edit("include/bloom/arith.h",[
    ("    std::size_t size() const { return nd ? coeffs.size() / nd : 0; }",
     """    using ExpandLab=void(*)(std::span<const uint16_t>,std::span<uint16_t>);
    std::size_t stored_nd_lab=0;
    ExpandLab expand_lab=nullptr;
    std::size_t size() const {
        const auto stride=expand_lab?stored_nd_lab:nd;
        return stride&&coeffs.size()%stride==0&&(!expand_lab||stride<=nd)?coeffs.size()/stride:0;
    }
    void column_lab(std::size_t index,std::span<uint16_t> out) const;"""),
    ("void set_fold_threads(unsigned n);", """std::vector<uint16_t> fold_ring_lab(std::span<const uint16_t>,std::size_t,const Ring&);
std::vector<uint16_t> fold_step_ring_lab(std::span<const uint16_t>,const Ring&);
void set_fold_threads(unsigned n);""")
])
edit("include/bloom/shake.h",[
    ("class Shake128 {","struct Ring;\nclass Shake128 {"),
    ("    Shake128(std::span<const uint8_t> prefix, std::span<const uint16_t> words);",
     "    Shake128(std::span<const uint8_t> prefix, std::span<const uint16_t> words);\n    Shake128(std::span<const uint8_t> prefix,const Ring& ring);")
])
edit("src/shake.cpp",[
    ("#include \"bloom/shake.h\"","#include \"bloom/shake.h\"\n#include \"bloom/arith.h\""),
    ("void Shake128::squeeze(std::span<uint8_t> out) {",
     """Shake128::Shake128(std::span<const uint8_t> prefix,const Ring& ring) {
    std::size_t i=0;
    auto absorb=[&](uint8_t v){xor_byte(s,i++,v);if(i==RATE){keccak_f(s);i=0;}};
    for(auto b:prefix)absorb(b);
    std::vector<uint16_t> col(ring.nd);
    for(std::size_t j=0;j<ring.size();++j){
        ring.column_lab(j,col);
        for(auto w:col){absorb(uint8_t(w));absorb(uint8_t(w>>8));}
    }
    xor_byte(s,i,0x1f);xor_byte(s,RATE-1,0x80);
}
void Shake128::squeeze(std::span<uint8_t> out) {""")
])
edit("src/lrs.cpp",[
    ("const auto tau = fold(psi, 1, ring.coeffs, nd);","const auto tau = fold_ring_lab(psi,1,ring);"),
    ("std::vector<uint16_t> T = fold_step(C.phi0, ring.coeffs, ring.nd); // columns of T_1, length D",
     "std::vector<uint16_t> T = fold_step_ring_lab(C.phi0,ring); // columns of T_1, length D"),
    ("std::vector<uint16_t> T = fold_step(C.phi0, ring.coeffs, ring.nd);",
     "std::vector<uint16_t> T = fold_step_ring_lab(C.phi0,ring);"),
    ("    Shake128(prefix,ring.coeffs).squeeze(d);",
     "    if(ring.expand_lab)Shake128(prefix,ring).squeeze(d);else Shake128(prefix,ring.coeffs).squeeze(d);")
])
edit("src/arith.cpp",[
    ("void set_fold_threads(unsigned n) {", """void Ring::column_lab(std::size_t index,std::span<uint16_t> out) const {
    if(index>=size()||out.size()!=nd)throw std::invalid_argument("ring column");
    const auto stride=expand_lab?stored_nd_lab:nd;
    auto src=std::span<const uint16_t>(coeffs.data()+index*stride,stride);
    if(expand_lab)expand_lab(src,out);
    else std::copy(src.begin(),src.end(),out.begin());
}
void set_fold_threads(unsigned n) {"""),
    ("std::vector<uint16_t> fold_step(std::span<const uint16_t> phi,", """// Chunk each wide dot product into exact SIMD-safe blocks. The sum
// modulo p of the block results is identical to the wide reference dot.
static void implicit_dots(const int16_t* ph,std::size_t rows,std::size_t len,
                          const uint16_t* col,uint16_t* out,std::size_t stride,
                          std::vector<int16_t>& chunk){
    std::fill(chunk.begin(),chunk.end(),0);
    for(std::size_t i=0;i<rows;++i)out[i*stride]=0;
    for(std::size_t j=0;j<len;j+=256){
        const auto w=std::min<std::size_t>(256,len-j);
        for(std::size_t i=0;i<rows;++i)std::copy_n(ph+i*len+j,w,chunk.data()+i*w);
        std::array<uint16_t,8> tmp{};
        dots_dispatch(chunk.data(),rows,w,col+j,tmp.data(),1);
        for(std::size_t i=0;i<rows;++i)out[i*stride]=uint16_t((uint32_t(out[i*stride])+tmp[i])%P);
    }
}
std::vector<uint16_t> fold_ring_lab(std::span<const uint16_t> phi,std::size_t rows,const Ring& ring){
    if(!ring.expand_lab)return fold(phi,rows,ring.coeffs,ring.nd);
    if(!ring.size()||rows==0||rows>8||phi.size()!=rows*ring.nd)throw std::invalid_argument("implicit fold");
    const auto ph=centre(phi);const auto n=ring.size();std::vector<uint16_t> out(rows*n);
    parallel_for(n,[&](std::size_t lo,std::size_t hi){
        std::vector<uint16_t> col(ring.nd);std::vector<int16_t> chunk(rows*256);
        for(std::size_t c=lo;c<hi;++c){ring.column_lab(c,col);
            implicit_dots(ph.data(),rows,ring.nd,col.data(),out.data()+c,n,chunk);}
    });return out;
}
std::vector<uint16_t> fold_step_ring_lab(std::span<const uint16_t> phi,const Ring& ring){
    if(!ring.expand_lab)return fold_step(phi,ring.coeffs,ring.nd);
    constexpr std::size_t L=8,DT=8;
    if(!ring.size()||ring.size()%DT||phi.size()!=L*ring.nd)throw std::invalid_argument("implicit fold step");
    const auto started=std::chrono::steady_clock::now();const auto ph=centre(phi);
    const auto M=ring.size()/DT;std::vector<uint16_t> out(M*L*DT);
    parallel_for(M,[&](std::size_t lo,std::size_t hi){
        std::vector<uint16_t> col(ring.nd);std::vector<int16_t> chunk(L*256);
        for(std::size_t r=lo;r<hi;++r)for(std::size_t a=0;a<DT;++a){
            ring.column_lab(a*M+r,col);
            implicit_dots(ph.data(),L,ring.nd,col.data(),out.data()+r*L*DT+a,DT,chunk);
        }
    });
    fold_elapsed_ns+=uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now()-started).count());
    return out;
}
std::vector<uint16_t> fold_step(std::span<const uint16_t> phi,""")
])

# Read-only external expanded columns (lifetime owned by the benchmark).
# Same digest and proof, no alternate transcript or persistent cache trust.
edit("include/bloom/arith.h",[
    ("    ExpandLab expand_lab=nullptr;","    ExpandLab expand_lab=nullptr;\n    std::span<const uint16_t> mapped_lab{};"),
    ("        const auto stride=expand_lab?stored_nd_lab:nd;\n        return stride",
     """        if(!mapped_lab.empty())return nd&&!expand_lab&&coeffs.empty()&&mapped_lab.size()%nd==0?mapped_lab.size()/nd:0;
        const auto stride=expand_lab?stored_nd_lab:nd;
        return stride""")
])
edit("src/arith.cpp",[
    ("    const auto stride=expand_lab?stored_nd_lab:nd;",
     """    if(!mapped_lab.empty()){
        std::copy_n(mapped_lab.data()+index*nd,nd,out.begin());return;
    }
    const auto stride=expand_lab?stored_nd_lab:nd;"""),
    ("std::vector<uint16_t> fold_ring_lab(std::span<const uint16_t> phi,std::size_t rows,const Ring& ring){",
     """// Pack challenge rows ONCE, not per ring column. Each chunk has its
// own contiguous row layout matching the existing exact SIMD kernels.
static std::vector<int16_t> pack_wide_phi(std::span<const uint16_t> phi,std::size_t rows,std::size_t len){
    auto ph=centre(phi);std::vector<int16_t> packed(phi.size());
    for(std::size_t j=0;j<len;j+=256){
        const auto w=std::min<std::size_t>(256,len-j);
        for(std::size_t i=0;i<rows;++i)std::copy_n(ph.data()+i*len+j,w,packed.data()+j*rows+i*w);
    }
    return packed;
}
static void packed_wide_dots(const int16_t* ph,std::size_t rows,std::size_t len,
                            const uint16_t* col,uint16_t* out,std::size_t stride){
    std::array<uint32_t,8> sums{};
    for(std::size_t j=0;j<len;j+=256){
        const auto w=std::min<std::size_t>(256,len-j);std::array<uint16_t,8> tmp{};
        dots_dispatch(ph+j*rows,rows,w,col+j,tmp.data(),1);
        for(std::size_t i=0;i<rows;++i)sums[i]+=tmp[i];
    }
    for(std::size_t i=0;i<rows;++i)out[i*stride]=uint16_t(sums[i]%P);
}
std::vector<uint16_t> fold_ring_lab(std::span<const uint16_t> phi,std::size_t rows,const Ring& ring){
    if(!ring.mapped_lab.empty()){
        if(!ring.size()||!rows||rows>8||phi.size()!=rows*ring.nd||ring.nd>4096)throw std::invalid_argument("mapped fold");
        const auto ph=pack_wide_phi(phi,rows,ring.nd);const auto n=ring.size();
        std::vector<uint16_t> out(rows*n);
        parallel_for(n,[&](std::size_t lo,std::size_t hi){
            for(std::size_t c=lo;c<hi;++c)packed_wide_dots(ph.data(),rows,ring.nd,ring.mapped_lab.data()+c*ring.nd,out.data()+c,n);
        });return out;
    }"""),
    ("std::vector<uint16_t> fold_step_ring_lab(std::span<const uint16_t> phi,const Ring& ring){",
     """std::vector<uint16_t> fold_step_ring_lab(std::span<const uint16_t> phi,const Ring& ring){
    if(!ring.mapped_lab.empty()){
        constexpr std::size_t L=8,DT=8;
        if(!ring.size()||ring.size()%DT||phi.size()!=L*ring.nd||ring.nd>4096)throw std::invalid_argument("mapped fold step");
        const auto started=std::chrono::steady_clock::now();
        const auto ph=pack_wide_phi(phi,L,ring.nd);const auto M=ring.size()/DT;
        std::vector<uint16_t> out(M*L*DT);
        parallel_for(M,[&](std::size_t lo,std::size_t hi){
            // Scan contiguous ranges of the disk-backed input rather than
            // alternating eight distant pages for every column.
            for(std::size_t a=0;a<DT;++a)for(std::size_t r=lo;r<hi;++r)
                packed_wide_dots(ph.data(),L,ring.nd,ring.mapped_lab.data()+(a*M+r)*ring.nd,out.data()+r*L*DT+a,DT);
        });
        fold_elapsed_ns+=uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now()-started).count());
        return out;
    }""")
])
edit("src/lrs.cpp",[
    ("    if(ring.expand_lab)Shake128(prefix,ring).squeeze(d);else Shake128(prefix,ring.coeffs).squeeze(d);",
     """    if(!ring.mapped_lab.empty()){
        if(!ring.size())throw std::invalid_argument("mapped ring shape");
        Shake128(prefix,ring.mapped_lab).squeeze(d);
    }else if(ring.expand_lab)Shake128(prefix,ring).squeeze(d);else Shake128(prefix,ring.coeffs).squeeze(d);""")
])
