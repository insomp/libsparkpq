#include "threshold_wire.hpp"
#include <iostream>
#include <stdexcept>
#include <string>

using namespace sparkpq::native_bloom;
namespace t = threshold;
namespace w = t::wire;

static unsigned checks;
void check(bool ok) { ++checks; if (!ok) throw std::runtime_error("check number "+std::to_string(checks)); }
template<class F> void invalid(F&& f) {
    try { f(); } catch(const std::invalid_argument&) { check(true); return; }
    check(false);
}
Coeffs pk(unsigned first) { Coeffs p(128); p[0]=first; return p; }
int main() {
    w::Context c;
    c.chain[0]=1;c.previous_root[0]=2;c.prevouts={Seed{3},Seed{4}};
    c.principal=w::fixed_principal;c.fee=42;c.destination={0,1,2};
    auto cb=w::encode_context(c);check(w::encode_context(w::decode_context(cb))==cb);
    cb.pop_back();invalid([&]{w::decode_context(cb);});
    c.prevouts[1]=c.prevouts[0];invalid([&]{w::encode_context(c);});
    c.prevouts.pop_back();c.fee=w::fixed_principal;invalid([&]{w::encode_context(c);});
    t::FundedCoin f;f.coin.key=pk(1);f.coin.note=Bytes(w::envelope_bytes);f.coin.note[0]=3;
    f.roles={pk(2),pk(3),pk(4)};
    auto fb=w::encode_coin(f);check(fb.size()==2569);check(w::encode_coin(w::decode_coin(fb))==fb);
    auto tamper=fb;tamper[5]=255;tamper[4]=255;invalid([&]{w::decode_coin(tamper);});
    tamper=fb;tamper.back()=5;check(w::encode_coin(w::decode_coin(tamper))!=fb);
    tamper.push_back(0);invalid([&]{w::decode_coin(tamper);});
    f.roles[0]=f.coin.key;invalid([&]{w::encode_coin(f);});
    w::Spend s;s.input.tag.resize(128);
    for (size_t i=0;i<128;++i) s.input.tag[i]=i%4;
    s.input.proof={7};s.approvals={Bytes{8},Bytes{9}};s.auth_keys={pk(2),pk(3)};
    auto sb=w::encode_spend(s);auto sr=w::decode_spend(sb);
    check(s.input.tag==sr.input.tag);check(w::encode_spend(sr)==sb);check(sb[4]==0xe4);
    tamper=sb;tamper.push_back(0);invalid([&]{w::decode_spend(tamper);});
    for(size_t i=0;i<sb.size();++i) {
        Bytes prefix(sb.begin(),sb.begin()+i);invalid([&]{w::decode_spend(prefix);});
    }
    s.input.tag[127]=4;invalid([&]{w::encode_spend(s);});
    s.input.tag[127]=3;s.auth_keys[0]=s.auth_keys[1];invalid([&]{w::encode_spend(s);});
    s.auth_keys[0]=pk(1);s.approvals[1].clear();invalid([&]{w::encode_spend(s);});
    std::cout<<"PASS "<<checks<<" threshold wire checks including every truncated spend prefix\n";
}
