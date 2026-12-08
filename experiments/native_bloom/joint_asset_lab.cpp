#include "joint_asset_lab.hpp"
#include <bloom/lrs.h>
#include <bloom/shake.h>
#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cmath>
#include <stdexcept>
#include <string>
#include <utility>
#include <sys/random.h>

namespace sparkpq::joint_lab {
namespace {
using namespace bloom;
constexpr size_t blinds = 24, key_width = 16;
enum AssetIndex : unsigned {
    firo=static_cast<unsigned>(RegtestAsset::firo),
    test_usdc=static_cast<unsigned>(RegtestAsset::usdc),
    test_usdt=static_cast<unsigned>(RegtestAsset::usdt)
};
enum Control : unsigned {
    valid, repeated_secret, two_asset_swap, inactive_two_asset, incorrect_count, wrong_subset,
    stablecoin_swap, fee_from_usdc, fee_from_usdt, inflated_usdt, inactive_three_asset,
    multiple_asset_ids, wrapped_usdc
};
struct Layout {
    const bool compact, three_assets;
    const size_t assets, inputs, notes, blind_offset, stride, carry, signer, width;
    explicit Layout(unsigned version)
        : compact(version != 1), three_assets(version == 3), assets(three_assets ? 3 : 2),
          inputs(three_assets ? 3 : 2), notes(three_assets ? 7 : 4),
          blind_offset(compact ? assets + 1 : 5), stride(blind_offset + blinds),
          carry(notes * stride), signer(carry + (three_assets ? 4 : (compact ? 2 : 1))),
          width(signer + (compact ? 2 : 3) * key_width + (compact ? 0 : 1)) {}
    size_t selector_bit(size_t i) const {
        return compact ? carry * D + assets * 21 + i : (width - 1) * D + i;
    }
    size_t slack_bit(size_t note, size_t asset, unsigned b) const {
        // V3 uses 63 bits for carries, three omitted-signer bits, then slack.
        const size_t offset = three_assets ? 3 * 21 + 3 : D;
        return carry * D + offset + (assets * note + asset) * 7 + b;
    }
};
struct Statement {
    uint8_t version{};
    Seed context{};
    uint64_t fee{};
    PolyVec commitments;
    std::array<std::vector<uint16_t>, 3> keys;
};
void require(bool ok, const char* message) {
    if (!ok) throw std::invalid_argument(message);
}
Seed fresh() {
    Seed seed{};
    size_t offset = 0;
    while (offset < seed.size()) {
        const auto n = getrandom(seed.data() + offset, seed.size() - offset, 0);
        if (n < 0 && errno == EINTR) continue;
        require(n > 0, "randomness");
        offset += size_t(n);
    }
    return seed;
}
Seed domain(const std::string& label) {
    Seed seed{};
    Shake128(Bytes(label.begin(), label.end())).squeeze(seed);
    return seed;
}
uint16_t field(int64_t x) {
    x %= int64_t(P);
    return uint16_t(x < 0 ? x + P : x);
}
void term(LinearConstraint& row, size_t index, int64_t value) {
    if (value != 0) row.terms.emplace_back(index, field(value));
}
size_t bit(size_t poly, size_t coefficient = 0) { return poly * D + coefficient; }
void append_word(Bytes& data, uint16_t x) {
    require(x < P, "noncanonical coefficient");
    data.push_back(uint8_t(x));
    data.push_back(uint8_t(x >> 8));
}
Bytes encode(const Statement& s) {
    Bytes data{'J','A','L',s.version};
    data.insert(data.end(), s.context.begin(), s.context.end());
    for (unsigned i = 0; i < 8; ++i) data.push_back(uint8_t(s.fee >> (8*i)));
    for (const auto& c : s.commitments) for (auto x : c) append_word(data, uint16_t(x));
    for (const auto& key : s.keys) {
        require(key.size() == 2*D, "key size");
        for (auto x : key) append_word(data, x);
    }
    return data;
}
Statement decode(const Bytes& data) {
    require(data.size() >= 4 && data[0]=='J' && data[1]=='A' && data[2]=='L' && data[3]>=1 && data[3]<=3, "statement");
    require(data.size() == (data[3] == 3 ? three_asset_statement_bytes : statement_bytes), "statement length");
    Statement s;
    s.version=data[3];
    s.commitments.resize(Layout(s.version).notes);
    std::copy_n(data.begin()+4,32,s.context.begin());
    for (unsigned i=0; i<8; ++i) s.fee |= uint64_t(data[36+i]) << (8*i);
    size_t pos=44;
    auto read_word = [&]() {
        uint16_t x = uint16_t(data[pos] + 256u*data[pos+1]); pos+=2;
        require(x<P,"field range"); return x;
    };
    for (auto& c : s.commitments) for (auto& x : c) x=read_word();
    for (auto& key : s.keys) {
        key.resize(2*D);
        for (auto& x : key) x=read_word();
        require(std::any_of(key.begin(),key.end(),[](auto x){return x!=0;}),"zero key");
    }
    require(s.keys[0]!=s.keys[1] && s.keys[0]!=s.keys[2] && s.keys[1]!=s.keys[2],"duplicate policy key");
    return s;
}
PublicParams key_parameters() {
    return setup(make_params(1,0,true), domain("SparkPQ/JAL/authorization/v1"));
}
KeyPair test_role_key(const PublicParams& kp,const Seed& private_seed,size_t role) {
    const std::string label="SparkPQ/JAL3/regtest/disclosed-signing-role/v1";
    Bytes frame(label.begin(),label.end());
    frame.push_back(uint8_t(role));
    frame.insert(frame.end(),private_seed.begin(),private_seed.end());
    Seed coins{};
    Shake256(frame).squeeze(coins);
    return keygen(kp,coins);
}
Seed roster_fingerprint(const Statement& statement) {
    const std::string domain="SparkPQ/JAL3/regtest/disclosed-policy-roster/v1";
    Bytes frame(domain.begin(),domain.end());
    for (const auto& key:statement.keys) for(auto c:key) append_word(frame,c);
    Seed out{};
    Shake256(frame).squeeze(out);
    return out;
}
PublicParams parameters(const Statement& s) {
    const Layout layout(s.version);
    const auto [compact,three_assets,asset_count,inputs,notes,blind_offset,stride,carry,signer,width] = layout;
    auto p = make_params(1,0,true);
    p.n=notes; p.nB=0; p.m=width; p.m1=width+1;
    p.s1=1.2*140*std::sqrt(double(width*D+1));
    p.s3=std::sqrt(337.*(width*D+2));
    // The v3 domain fixes the regtest asset IDs, order, base units and fee asset.
    const char* joint_domain = three_assets
        ? "SparkPQ/JAL/joint/v3/regtest/FIRO8-USDC6-USDT6/fee-FIRO/3in4out"
        : (compact ? "SparkPQ/JAL/joint/v2" : "SparkPQ/JAL/joint/v1");
    auto pp=setup(p,domain(joint_domain));
    pp.experimental=true;
    Shake128 x(domain(three_assets ? "SparkPQ/JAL/value-generator/v3/regtest/FIRO8-USDC6-USDT6" : "SparkPQ/JAL/value-generator/v1"));
    const size_t public_lanes = asset_count + 1;
    PolyVec generators(public_lanes + blinds);
    for (auto& g:generators) for (auto& c:g) c=x.uniform_mod(P);
    pp.A.assign(notes*width,Poly{});
    for (size_t i=0;i<notes;++i) {
        const size_t base=i*stride;
        for (size_t j=0;j<public_lanes;++j) pp.A[i*width+base+j]=generators[j];
        for (size_t j=0;j<blinds;++j) pp.A[i*width+base+blind_offset+j]=generators[public_lanes+j];
        if (compact) {
            // Binary coefficients give an exact integer Hamming weight in [0,64].
            // The inactive amount and its seven-bit slack must both be zero.
            for (size_t asset=0; asset<asset_count; ++asset) {
                LinearConstraint row;
                for (size_t b=0; b<D; ++b) term(row,bit(base+asset,b),1);
                for (unsigned b=0; b<7; ++b) term(row,layout.slack_bit(i,asset,b),1<<b);
                if (three_assets) {
                    term(row,bit(base+asset_count,asset),-int(D));
                } else {
                    term(row,bit(base+2),asset==0 ? int(D) : -int(D));
                    row.rhs=asset==0 ? D : 0;
                }
                pp.extra.push_back(std::move(row));
            }
        } else {
            for (size_t b=0;b<D;++b) {
                LinearConstraint a0,a1;
                term(a0,bit(base,b),1); term(a0,bit(base+3,b),1); term(a0,bit(base+2),1);
                a0.rhs=1; pp.extra.push_back(std::move(a0));
                term(a1,bit(base+1,b),1); term(a1,bit(base+4,b),1); term(a1,bit(base+2),-1);
                pp.extra.push_back(std::move(a1));
            }
        }
        LinearConstraint pad;
        const size_t label_bits = three_assets ? asset_count : 1;
        if (three_assets) {
            LinearConstraint select_one;
            for (size_t b=0;b<label_bits;++b) term(select_one,bit(base+asset_count,b),1);
            select_one.rhs=1;
            pp.extra.push_back(std::move(select_one));
        }
        for (size_t b=label_bits;b<D;++b) term(pad,bit(base+asset_count,b),1);
        pp.extra.push_back(std::move(pad));
    }
    pp.Ah=to_ntt(pp.A);
    for (unsigned asset=0;asset<asset_count;++asset) {
        for (unsigned limb=0;limb<8;++limb) {
            LinearConstraint row;
            for (size_t i=0;i<notes;++i) for(unsigned b=0;b<8;++b)
                term(row,bit(i*stride+asset,8*limb+b),(i<inputs?1:-1)*(1<<b));
            for (unsigned b=0;b<3;++b) {
                if(limb>0) term(row,bit(carry,asset*21+3*(limb-1)+b),1<<b);
                if(limb<7) term(row,bit(carry,asset*21+3*limb+b),-256*(1<<b));
            }
            const int fee_byte=asset==0?int((s.fee>>(8*limb))&255):0;
            row.rhs=field(fee_byte+(limb>0?4:0)-(limb<7?1024:0));
            pp.extra.push_back(std::move(row));
        }
    }
    const auto kp=key_parameters();
    LinearConstraint count;
    for (size_t i=0;i<3;++i) term(count,layout.selector_bit(i),1);
    count.rhs=compact ? 1 : 2;
    for (size_t slot=0;slot<(compact ? 2u : 3u);++slot) {
        for(size_t r=0;r<2;++r) for(size_t j=0;j<D;++j) {
            LinearConstraint eq;
            for(size_t l=0;l<key_width;++l) for(size_t b=0;b<D;++b) {
                const auto& a=kp.A[r*key_width+l];
                const int64_t coefficient=j>=b ? int64_t(a[j-b]) : -int64_t(a[D+j-b]);
                term(eq,bit(signer+slot*key_width+l,b),coefficient);
            }
            if (compact) {
                // e_i selects the omitted key. Map the two slots to the
                // remaining keys in increasing order, using one shared selector.
                for(size_t omitted=0;omitted<3;++omitted) {
                    const size_t selected=slot+(slot>=omitted);
                    term(eq,layout.selector_bit(omitted),-int64_t(s.keys[selected][r*D+j]));
                }
            } else {
                term(eq,layout.selector_bit(slot),-int64_t(s.keys[slot][r*D+j]));
            }
            pp.extra.push_back(std::move(eq));
        }
    }
    pp.extra.push_back(std::move(count));
#ifdef SPARKPQ_JOINT_HINTED
    enable_hints_lab(pp);
#endif
    return pp;
}
Ring ring_for(const Statement& s) {
    Ring r{s.commitments.size()*D,{}};
    r.coeffs.reserve(64*s.commitments.size()*D);
    for(size_t i=0;i<64;++i) for(const auto& c:s.commitments) for(auto x:c) r.coeffs.push_back(uint16_t(x));
    return r;
}
Poly commit_note(const PublicParams& pp,const SecretKey& sk,const Layout& layout,size_t i) {
    const size_t stride=layout.stride, width=layout.width, start=i*stride;
    Poly cm{};
    for(size_t j=0;j<stride;++j) {
        Poly v{};
        for(size_t b=0;b<D;++b) v[b]=sk.s[bit(start+j,b)];
        cm=poly_add(cm,poly_mul(pp.A[i*width+start+j],v));
    }
    for(auto& x:cm)x%=P;
    return cm;
}
constexpr std::array<uint8_t,4> disclosed_magic{'J','D','O',3};

// The fixture and independent ledger checker use the same mapping of the
// registry to one binary amount lane and one one-hot label coefficient.
void set_three_asset_value(SecretKey& sk, const Layout& layout, size_t note,
                           size_t asset, uint64_t amount) {
    require(layout.three_assets && asset<layout.assets,"unknown regtest asset");
    const auto start=note*layout.stride;
    sk.s[bit(start+layout.assets,asset)]=1;
    for(size_t b=0;b<D;++b) sk.s[bit(start+asset,b)]=uint8_t((amount>>b)&1u);
}
int digit(uint64_t x,unsigned limb) { return int((x>>(8*limb))&255); }
}
static Fixture generate(unsigned variant, Control control, unsigned version,
                        const FundedContext* context=nullptr, Bytes* public_blinds=nullptr,
                        const FundedContext* policy_seed=nullptr) {
    require(version>=1 && version<=3,"fixture version");
    const Layout layout(version);
    const auto [compact,three_assets,asset_count,inputs,notes,blind_offset,stride,carry,signer,width] = layout;
    require(variant <= 2,"fixture variant");
    Statement s;
    s.version=uint8_t(version);
    s.commitments.resize(notes);
    s.context=context ? *context : fresh(); s.fee=three_assets ? 1000000 : 7;
    if(public_blinds) {
        require(three_assets && variant==0 && control==valid && context,"disclosure profile");
        public_blinds->assign(disclosed_blind_bytes,0);
        std::copy(disclosed_magic.begin(),disclosed_magic.end(),public_blinds->begin());
    }
    // Independent owner secrets; only the selected subset is copied.
    const auto kp=key_parameters();
    std::array<KeyPair,3> parties;
    for(size_t i=0;i<3;++i) {
        parties[i]=policy_seed ? test_role_key(kp,*policy_seed,i) : keygen(kp,fresh());
        s.keys[i]=parties[i].pk;
    }
    auto pp=parameters(s);
    std::vector<uint64_t> amounts{100007,250001,100000,250001};
    std::vector<unsigned> assets{0,1,0,1};
    if (three_assets) {
        // The first three notes are inputs. Amounts use the registry's base units.
        assets={firo,test_usdc,test_usdt,firo,test_usdc,test_usdc,test_usdt};
        amounts={100000000,100000000,80000000,99000000,60000000,40000000,80000000};
        if (variant==1) {
            assets={test_usdc,test_usdt,firo,test_usdt,firo,test_usdc,test_usdt};
            amounts={UINT64_MAX,UINT64_MAX,s.fee,1,0,UINT64_MAX,UINT64_MAX-1};
        } else if (variant==2) {
            assets={test_usdt,firo,test_usdc,test_usdc,firo,test_usdt,firo};
            amounts={50000000,200000000,15000000,15000000,100000000,50000000,99000000};
        }
    } else if (variant==1) {
        amounts={7,UINT64_MAX,0,UINT64_MAX};
    } else if (variant==2) {
        amounts={UINT64_MAX,UINT64_MAX,UINT64_MAX,UINT64_MAX-7};
        assets={0,0,0,0};
    }
    SecretKey sk; sk.s.resize(width*D);
    Shake128 rng(fresh());
    for(size_t i=0;i<notes;++i) {
        const size_t start=i*stride;
        if (three_assets) {
            set_three_asset_value(sk,layout,i,assets[i],amounts[i]);
        } else {
            sk.s[bit(start+2)]=assets[i];
            for(size_t b=0;b<D;++b) {
                sk.s[bit(start+assets[i],b)]=uint8_t((amounts[i]>>b)&1u);
                if (compact) continue;
                sk.s[bit(start+3,b)]=1-assets[i]-sk.s[bit(start,b)];
                sk.s[bit(start+4,b)]=assets[i]-sk.s[bit(start+1,b)];
            }
        }
        if (compact) {
            const unsigned slack=D-std::popcount(amounts[i]);
            for(unsigned b=0;b<7;++b) sk.s[layout.slack_bit(i,assets[i],b)]=(slack>>b)&1u;
        }
        for(size_t j=0;j<blinds;++j) for(size_t b=0;b<D;++b) {
            const auto value=uint8_t(rng.uniform_mod(2));
            sk.s[bit(start+blind_offset+j,b)]=value;
            if(public_blinds) {
                const size_t position=(i*blinds+j)*D+b;
                (*public_blinds)[disclosed_magic.size()+position/8]|=uint8_t(value<<(position%8));
            }
        }
        s.commitments[i]=commit_note(pp,sk,layout,i);
    }
    for(unsigned asset=0;asset<asset_count;++asset) {
        int c=0;
        for(unsigned limb=0;limb<8;++limb) {
            int total=c-(asset==0?digit(s.fee,limb):0);
            for(size_t i=0;i<notes;++i) if (assets[i]==asset) total+=(i<inputs?1:-1)*digit(amounts[i],limb);
            require(total%256==0,"fixture balance"); c=total/256;
            require(c>=-4&&c<=3,"fixture carry");
            if(limb<7)for(unsigned b=0;b<3;++b)sk.s[bit(carry,asset*21+3*limb+b)]=((c+4)>>b)&1u;
        }
        require(c==0,"fixture top carry");
    }
    if (compact) sk.s[layout.selector_bit(variant)]=1;
    for(size_t i=0;i<3;++i) if(i!=variant) {
        const size_t slot=compact ? i-(i>variant) : i;
        if (!compact) sk.s[layout.selector_bit(i)]=1;
        std::copy(parties[i].sk.s.begin(),parties[i].sk.s.end(),sk.s.begin()+bit(signer+slot*key_width));
    }
    if (control==repeated_secret) {
        // A second copy of the same secret cannot satisfy both distinct slots.
        const size_t first=compact ? 0 : 1, second=compact ? 1 : 2;
        std::copy_n(sk.s.begin()+bit(signer+first*key_width),key_width*D,
                    sk.s.begin()+bit(signer+second*key_width));
    } else if (three_assets && control>=stablecoin_swap) {
        // Produce fresh proofs and commitments for invalid openings. Recompute
        // each slack so rejection tests the balance or asset selection rows.
        auto amount_at = [&](size_t note, size_t asset, uint64_t value) {
            for (size_t b=0;b<D;++b) sk.s[bit(note*stride+asset,b)]=(value>>b)&1u;
        };
        if (control==stablecoin_swap) { // move one base unit from USDT to USDC
            amount_at(4,test_usdc,amounts[4]+1);
            amount_at(6,test_usdt,amounts[6]-1);
        } else if (control==fee_from_usdc || control==fee_from_usdt) { // charge the FIRO fee to a stablecoin
            amount_at(3,firo,amounts[3]+s.fee);
            const size_t note=control==fee_from_usdc ? 4 : 6;
            amount_at(note,assets[note],amounts[note]-s.fee);
        } else if (control==inflated_usdt) { // inflate USDT by one unit
            amount_at(6,test_usdt,amounts[6]+1);
        } else if (control==inactive_three_asset) { // balanced amounts hidden in inactive lanes
            amount_at(0,test_usdt,1);
            amount_at(3,test_usdt,1);
        } else if (control==wrapped_usdc) {
            // The USDC output sum equals input + 2^64. Open every interior
            // carry honestly so only the absent terminal carry forbids it.
            amount_at(4,test_usdc,UINT64_MAX);
            amount_at(5,test_usdc,amounts[1]+1);
            int carry_value=0;
            for (unsigned limb=0;limb<8;++limb) {
                const int total=carry_value+digit(amounts[1],limb)
                    -digit(UINT64_MAX,limb)-digit(amounts[1]+1,limb);
                require(total%256==0,"wrapped fixture byte");
                carry_value=total/256;
                if (limb<7) for (unsigned b=0;b<3;++b) {
                    sk.s[bit(carry,test_usdc*21+3*limb+b)]=((carry_value+4)>>b)&1u;
                }
            }
            require(carry_value==-1,"wrapped fixture terminal carry");
        } else if (control==multiple_asset_ids) { // a note with two asset selectors
            sk.s[bit(asset_count,1)]=1;
        }
        for (size_t i=0;i<notes;++i) {
            for (size_t a=0;a<asset_count;++a) {
                unsigned weight=0;
                for (size_t b=0;b<D;++b) weight+=sk.s[bit(i*stride+a,b)];
                const unsigned slack=sk.s[bit(i*stride+asset_count,a)] ? D-weight : 0;
                for (unsigned b=0;b<7;++b) sk.s[layout.slack_bit(i,a,b)]=(slack>>b)&1u;
            }
            s.commitments[i]=commit_note(pp,sk,layout,i);
        }
    } else if (control==two_asset_swap || control==inactive_two_asset) {
        // Recommit the invalid amounts so rejection cannot come from stale commitments.
        if (control==two_asset_swap) {
            sk.s[bit(2*stride,0)]^=1;
            sk.s[bit(3*stride+1,0)]^=1;
        } else {
            // The same forbidden asset bit on both sides preserves both balances.
            sk.s[bit(1)]=1;
            sk.s[bit(2*stride+1)]=1;
        }
        for(size_t i=0;i<notes;++i) {
            const size_t start=i*stride;
            if (compact) {
                for(unsigned a=0;a<2;++a) {
                    unsigned weight=0;
                    for(unsigned b=0;b<D;++b) weight+=sk.s[bit(start+a,b)];
                    const unsigned slack=(assets[i]==a) ? D-weight : 0;
                    for(unsigned b=0;b<7;++b) sk.s[layout.slack_bit(i,a,b)]=(slack>>b)&1u;
                }
            } else if (control==two_asset_swap) {
                sk.s[bit(start+3)]=1-assets[i]-sk.s[bit(start)];
                sk.s[bit(start+4)]=assets[i]-sk.s[bit(start+1)];
            }
            s.commitments[i]=commit_note(pp,sk,layout,i);
        }
    } else if (control==incorrect_count) {
        sk.s[layout.selector_bit(0)]^=1; // invalid selector count
    } else if (control==wrong_subset) {
        // Keep the count valid, but claim another subset.
        std::swap(sk.s[layout.selector_bit(0)],sk.s[layout.selector_bit(1)]);
    }
    auto ring=ring_for(s);
    auto data=encode(s);
    SignStats stats;
    auto sig=sign(pp,ring,ring_digest(ring),0,sk,data,fresh(),&stats);
    require(sig.tag.empty(),"unexpected tag");
#ifdef SPARKPQ_JOINT_HINTED
    sig.proof=pack_hinted_lab(pp.prm,sig.proof);
#endif
    return {std::move(data),std::move(sig.proof),stats.attempts};
}
Fixture make_fixture(unsigned variant, unsigned version) { return generate(variant,valid,version); }
static bool verify_decoded(const Statement& s,const PublicParams& pp,
                           const Bytes& statement,const Bytes& proof) {
    const auto ring=ring_for(s);
#ifdef SPARKPQ_JOINT_HINTED
    const auto native=unpack_hinted_lab(pp.prm,proof);
    if(pack_hinted_lab(pp.prm,native)!=proof) return false;
    return bloom::verify(pp,ring,ring_digest(ring),statement,Signature{{},native});
#else
    return bloom::verify(pp,ring,ring_digest(ring),statement,Signature{{},proof});
#endif
}

bool verify(const Bytes& statement,const Bytes& proof) {
    if(proof.empty()||proof.size()>proof_limit) return false;
    try {
        const auto s=decode(statement);
        return verify_decoded(s,parameters(s),statement,proof);
    } catch(const std::exception&) { return false; }
}

FundedContext fresh_test_policy_seed() { return fresh(); }

FundedContext funded3_policy_fingerprint(const FundedContext& private_seed) {
    const auto kp=key_parameters();
    Statement s{};
    for(size_t i=0;i<s.keys.size();++i) s.keys[i]=test_role_key(kp,private_seed,i).pk;
    return roster_fingerprint(s);
}
FundedContext funded3_roster_fingerprint(const Bytes& statement) {
    const auto s=decode(statement);
    require(s.version==3,"expected regtest three-asset policy");
    return roster_fingerprint(s);
}

DisclosedFixture make_disclosed_funded3(const FundedContext& context,const FundedContext* private_policy_seed) {
    DisclosedFixture out;
    out.fixture=generate(0,valid,3,&context,&out.public_blinds,private_policy_seed);
    return out;
}

bool verify_disclosed_funded3(const FundedContext& context,const Bytes& statement,
                             const Bytes& proof,const Bytes& public_blinds,
                             const FundedAmounts& ledger,const FundedContext* expected_roster) {
    if(proof.empty() || proof.size()>proof_limit || public_blinds.size()!=disclosed_blind_bytes ||
       !std::equal(disclosed_magic.begin(),disclosed_magic.end(),public_blinds.begin())) return false;
    try {
        const auto s=decode(statement);
        if(s.version!=3 || s.context!=context || s.fee!=1000000) return false;
        if(expected_roster && roster_fingerprint(s)!=*expected_roster) return false;
        const Layout layout(s.version);
        const auto pp=parameters(s);
        // Public note openings only. The checker never handles any signer keys.
        SecretKey disclosed;
        disclosed.s.resize(layout.width*D);
        for(size_t i=0;i<ledger.size();++i) {
            set_three_asset_value(disclosed,layout,i,static_cast<unsigned>(ledger[i].asset),ledger[i].amount);
            const size_t start=i*layout.stride+layout.blind_offset;
            for(size_t j=0;j<blinds*D;++j) {
                const size_t pos=i*blinds*D+j;
                disclosed.s[start*D+j]=(public_blinds[disclosed_magic.size()+pos/8]>>(pos%8))&1;
            }
            if(commit_note(pp,disclosed,layout,i)!=s.commitments[i]) return false;
        }
        return verify_decoded(s,pp,statement,proof);
    } catch(const std::exception&) {return false;}
}
void check_three_asset_negative_controls() {
    for (Control control : {repeated_secret,incorrect_count,wrong_subset,stablecoin_swap,
                            fee_from_usdc,fee_from_usdt,inflated_usdt,inactive_three_asset,
                            multiple_asset_ids,wrapped_usdc}) {
        auto bad=generate(0,control,3);
        require(!verify(bad.statement,bad.proof),"three-asset negative control accepted");
    }
}
void check_negative_controls() {
    for(unsigned version : {1u,2u}) for(Control control : {repeated_secret,two_asset_swap,inactive_two_asset,incorrect_count,wrong_subset}) {
        auto bad=generate(0,control,version);
        require(!verify(bad.statement,bad.proof),"negative control accepted");
    }
}
}
