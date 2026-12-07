#include <sparkpq/protocol.hpp>
#include <algorithm>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>

using namespace sparkpq;
namespace ref = sparkpq::reference;
namespace {
int checks = 0;
#define CHECK(...) do { ++checks; if (!(__VA_ARGS__)) throw std::runtime_error( \
    std::string(__FILE__) + ":" + std::to_string(__LINE__) + ": " + #__VA_ARGS__); } while (false)
template<typename F> void check_throws(F&& f) {
    bool threw = false;
    try { f(); } catch (const std::exception&) { threw = true; }
    CHECK(threw);
}
Id id(Byte b) { Id out{}; out[0] = b; return out; }
Profile test_profile() { return {id(1), 2, 2, 2, 64, 256, 4096}; }
Bytes statement_bytes(const Statement& st) {
    Bytes result;
    write_research_statement(st, [&](ByteView b) { result.insert(result.end(), b.begin(), b.end()); });
    return result;
}
// INSECURE TEST DOUBLE. A proof is simply a copy of public data and is
// publicly forgeable. Only linked into sparkpq_tests, never into libsparkpq.
// It checks API plumbing, NOT the cryptographic construction.
class TestOnlyBackend : public ProofBackend {
public:
    bool supports(const Profile& p) const override { return p.parameter_id == id(1); }
    bool valid_key(const Profile&, ByteView k) const override {
        return k.size() == 2 && k[0] < 16 && k[1] < 16;
    }
    bool valid_tag(const Profile&, ByteView t) const override {
        return t.size() == 2 && t[0] < 16 && t[1] < 16;
    }
    Bytes derive_tag(const Profile&, ByteView s) const override {
        return {static_cast<Byte>(s[0] + 2), static_cast<Byte>(s[1] + 3)};
    }
    Bytes prove(const Statement& st, std::size_t i, ByteView s) const override {
        auto k = st.ring.at(st.profile, i);
        if (k[0] != s[0] || k[1] != s[1]) return {};
        return statement_bytes(st);
    }
    bool verify(const Statement& st, ByteView proof) const override {
        auto encoded = statement_bytes(st);
        return proof.size() == encoded.size() && std::equal(proof.begin(), proof.end(), encoded.begin());
    }
};
class ThrowingBackend final : public TestOnlyBackend {
public:
    bool verify(const Statement&, ByteView) const override { throw std::runtime_error("backend exception"); }
};
class RejectingBackend final : public TestOnlyBackend {
public:
    bool verify(const Statement&, ByteView) const override { return false; }
};
void arithmetic() {
    const ref::Matrix B({17, 1, 2, 3}, {2,3,5, 7,11,13});
    CHECK(ref::derive_tag(B, Bytes{1,0,1}) == ref::Coefficients{7,3});
    CHECK(ref::model_public_key(B, Bytes{1,0,1}) == ref::Coefficients{7,3});
    CHECK(ref::derive_tag(B, Bytes{0,0,0}) == ref::Coefficients{0,0});
    CHECK(ref::derive_tag(B, Bytes{0,1,0}) == ref::Coefficients{3,11});
    const ref::Matrix x({17, 4, 1, 1}, {0,1,0,0});
    CHECK(ref::derive_tag(x, Bytes{0,0,0,1}) == ref::Coefficients{16,0,0,0});
    const ref::Matrix M({17, 4, 1, 2}, {1,2,3,4, 4,3,2,1});
    CHECK(ref::derive_tag(M, Bytes{1,0,0,0, 0,1,0,0}) == ref::Coefficients{0,6,6,6});
    const ref::Matrix big({0x7fffffffU, 1, 1, 2}, {0x7ffffffeU,0x7ffffffeU});
    CHECK(ref::derive_tag(big, Bytes{1,1}) == ref::Coefficients{0x7ffffffdU});
    check_throws([&]{ ref::derive_tag(B, Bytes{1,2,0}); });
    check_throws([&]{ ref::derive_tag(B, Bytes{1,0}); });
    check_throws([]{ ref::Matrix m({1,1,1,1}, {0}); });
    check_throws([]{ ref::Matrix m({17,3,1,1}, {0,0,0}); });
    check_throws([]{ ref::Matrix m({17,1,1,1}, {17}); });
    check_throws([]{ ref::Matrix m({17,1,1,2}, {0}); });
    check_throws([]{ ref::Matrix m({17,4096,1024,1024}, {}); });
    const ref::Coefficients coeffs{0,1,16};
    auto encoded = ref::encode_coefficients(coeffs, 17);
    CHECK(encoded == Bytes{0,0,0,0,1,0,0,0,16,0,0,0});
    CHECK(ref::decode_coefficients(encoded, 3, 17) == coeffs);
    CHECK(!ref::decode_coefficients(encoded, 2, 17));
    encoded[8] = 17;
    CHECK(!ref::decode_coefficients(encoded, 3, 17));
    check_throws([]{ ref::encode_coefficients(ref::Coefficients{17}, 17); });
}
void randomized_arithmetic() {
    // Independent convolution: accumulate signed polynomial coefficients
    // before folding at X^d=-1, instead of reducing each multiply/add.
    std::mt19937 rng(123456); // tests only
    for (unsigned iteration = 0; iteration < 250; ++iteration) {
        const std::size_t d = std::size_t{1} << (rng() % 5);
        const std::size_t rows = 1 + rng() % 3, cols = 1 + rng() % 4;
        const ref::Coeff p = static_cast<ref::Coeff>(2 + rng() % 100000);
        ref::Coefficients a(rows * cols * d);
        Bytes s(cols * d);
        for (auto& c : a) c = static_cast<ref::Coeff>(rng() % p);
        for (auto& c : s) c = static_cast<Byte>(rng() % 2);
        const ref::Matrix B({p,d,rows,cols}, a);
        ref::Coefficients want(rows * d);
        for (std::size_t r = 0; r < rows; ++r) {
            std::vector<std::int64_t> poly(2*d, 0);
            for (std::size_t c = 0; c < cols; ++c)
                for (std::size_t k = 0; k < d; ++k)
                    for (std::size_t i = 0; i < d; ++i)
                        poly[i+k] += std::int64_t{a[(r*cols+c)*d+i]} * s[c*d+k];
            for (std::size_t k = 0; k < d; ++k) {
                auto value = (poly[k]-poly[k+d]) % std::int64_t{p};
                if (value < 0) value += p;
                want[r*d+k] = static_cast<ref::Coeff>(value);
            }
        }
        CHECK(ref::derive_tag(B, s) == want);
        CHECK(ref::decode_coefficients(ref::encode_coefficients(want,p), want.size(),p) == want);
    }
}
void protocol() {
    const auto p = test_profile();
    const auto chain = id(2);
    const Bytes ring{0,1, 1,0, 1,1}, ring2{1,1, 1,0, 0,1};
    const Bytes message{4,5}, message2{4,6}, secret{1,0};
    const Signature sample{p.parameter_id, chain, {3,3}, {7,8}};
    const Engine disabled(p, chain);
    CHECK(p.valid());
    CHECK(!Profile{}.valid());
    CHECK(disabled.sign({ring},message,1,secret).status == Status::BackendUnavailable);
    CHECK(!disabled.sign({ring},message,1,secret).signature);
    CHECK(disabled.verify({ring},message,sample).status == Status::BackendUnavailable);
    CHECK(!disabled.verify({ring},message,sample).tag);
    CHECK(disabled.sign({ring},message,3,secret).status == Status::InvalidInput);
    CHECK(disabled.sign({ring},message,1,Bytes{2,1}).status == Status::InvalidInput);
    CHECK(disabled.sign({ring},message,1,Bytes{1}).status == Status::InvalidInput);
    CHECK(disabled.sign({ByteView(ring).first(5)},message,1,secret).status == Status::InvalidInput);
    CHECK(disabled.sign({ByteView(ring).first(2)},message,0,secret).status == Status::InvalidInput);
    CHECK(disabled.verify({Bytes(130,0)},message,sample).status == Status::InvalidInput);
    CHECK(disabled.verify({ring},Bytes(257,0),sample).status == Status::InvalidInput);
    check_throws([&]{ Engine e(Profile{},chain); });
    check_throws([&]{ Engine e(p,Id{}); });
    check_throws([&]{ RingView{ring}.at(p,3); });
    CHECK(RingView{ring}.count(p) == 3);
    CHECK(RingView{ring}.at(p,1)[0] == 1);
    auto wire = encode_research_signature(p,chain,sample);
    CHECK(wire.size() == 77);
    CHECK(wire[0] == 'S' && wire[4] == 1 && wire[69] == 2);
    const auto decoded = decode_research_signature(p,chain,wire);
    CHECK(decoded && decoded->parameter_id == p.parameter_id && decoded->chain_id == chain);
    CHECK(decoded->tag == sample.tag && decoded->proof == sample.proof);
    for (std::size_t i = 0; i < wire.size(); ++i)
        CHECK(!decode_research_signature(p,chain,ByteView(wire).first(i)));
    auto bad = wire; bad.push_back(0); CHECK(!decode_research_signature(p,chain,bad));
    bad = wire; bad[4] = 2; CHECK(!decode_research_signature(p,chain,bad));
    bad = wire; bad[5] ^= 1; CHECK(!decode_research_signature(p,chain,bad));
    bad = wire; bad[37] ^= 1; CHECK(!decode_research_signature(p,chain,bad));
    bad = wire; bad[69] = 0; CHECK(!decode_research_signature(p,chain,bad));
    bad = wire; bad[72] = 255; CHECK(!decode_research_signature(p,chain,bad));
    CHECK(!decode_research_signature(p,id(3),wire));
    auto malformed = sample; malformed.proof.clear();
    CHECK(disabled.verify({ring},message,malformed).status == Status::InvalidInput);
    check_throws([&]{ encode_research_signature(p,chain,malformed); });
    malformed = sample; malformed.tag.push_back(0);
    CHECK(disabled.verify({ring},message,malformed).status == Status::InvalidInput);
    malformed = sample; malformed.chain_id = id(3);
    CHECK(disabled.verify({ring},message,malformed).status == Status::WrongDomain);
    auto unsupported = p; unsupported.parameter_id = id(9);
    const auto fake = std::make_shared<TestOnlyBackend>();
    const Engine e(p,chain,fake), e2(p,id(3),fake), e3(unsupported,chain,fake);
    CHECK(e3.sign({ring},message,1,secret).status == Status::BackendUnavailable);
    CHECK(e.sign({ring},message,0,secret).status == Status::BackendError);
    CHECK(e.sign({Bytes{255,1,1,0}},message,1,secret).status == Status::InvalidInput);
    auto a = e.sign({ring},message,1,secret);
    auto b = e.sign({ring2},message2,1,secret);
    auto c = e.sign({ring},message,0,Bytes{0,1});
    CHECK(a.status == Status::Ok && a.signature);
    CHECK(b.status == Status::Ok && b.signature);
    CHECK(c.status == Status::Ok && c.signature);
    auto av = e.verify({ring},message,*a.signature);
    auto bv = e.verify({ring2},message2,*b.signature);
    auto cv = e.verify({ring},message,*c.signature);
    CHECK(av.status == Status::Ok && av.tag);
    CHECK(bv.status == Status::Ok && bv.tag);
    CHECK(cv.status == Status::Ok && cv.tag);
    CHECK(linked(*av.tag,*bv.tag));
    CHECK(!linked(*av.tag,*cv.tag));
    CHECK(e.verify({ring2},message,*a.signature).status == Status::InvalidProof);
    CHECK(e.verify({ring},message2,*a.signature).status == Status::InvalidProof);
    auto altered = *a.signature; altered.tag[0] ^= 1;
    CHECK(e.verify({ring},message,altered).status == Status::InvalidProof);
    altered = *a.signature; altered.tag[0] = 255;
    CHECK(e.verify({ring},message,altered).status == Status::InvalidInput);
    altered = *a.signature; altered.proof[0] ^= 1;
    CHECK(e.verify({ring},message,altered).status == Status::InvalidProof);
    CHECK(e2.verify({ring},message,*a.signature).status == Status::WrongDomain);
    altered = *a.signature; altered.chain_id = id(3);
    CHECK(e2.verify({ring},message,altered).status == Status::InvalidProof);
    auto x = e2.sign({ring},message,1,secret);
    CHECK(x.status == Status::Ok && x.signature);
    auto xv = e2.verify({ring},message,*x.signature);
    CHECK(xv.status == Status::Ok && xv.tag && !linked(*av.tag,*xv.tag));
    const Engine throwing(p,chain,std::make_shared<ThrowingBackend>());
    CHECK(throwing.verify({ring},message,*a.signature).status == Status::BackendError);
    CHECK(throwing.sign({ring},message,1,secret).status == Status::BackendError);
    const Engine rejecting(p,chain,std::make_shared<RejectingBackend>());
    CHECK(rejecting.verify({ring},message,*a.signature).status == Status::InvalidProof);
    CHECK(rejecting.sign({ring},message,1,secret).status == Status::InvalidProof);
    auto moved = std::move(*av.tag);
    CHECK(linked(moved,*bv.tag));
}
void parser_random_inputs() {
    std::mt19937 rng(8128);
    const auto p = test_profile();
    const auto chain = id(2);
    const auto valid = encode_research_signature(p, chain, Signature{p.parameter_id, chain, {0,0}, {1,2,3}});
    for (unsigned i = 0; i < 2000; ++i) {
        Bytes data;
        if ((i % 2) == 0) {
            data.resize(rng() % 256);
            for (auto& b : data) b = static_cast<Byte>(rng());
        } else {
            data = valid;
            data[rng() % data.size()] ^= static_cast<Byte>(1 + rng() % 255);
        }
        auto parsed = decode_research_signature(p,chain,data);
        if (parsed) CHECK(encode_research_signature(p,chain,*parsed) == data);
        else CHECK(!parsed);
    }
}
}
int main() {
    try {
        arithmetic(); randomized_arithmetic(); protocol(); parser_random_inputs();
        std::cout << "PASS: " << checks << " checks (including 250 arithmetic trials and 2000 parser cases).\n";
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n'; return 1;
    }
}
