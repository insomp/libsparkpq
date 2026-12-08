#include "shielded_scale_v6.hpp"
#include "shielded_owner_v6.hpp"
#include <bloom/shake.h>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <exception>
#include <stdexcept>
#include <string_view>
#include <thread>

namespace sparkpq::shielded::v6::scale {
namespace {
using bloom::D;
using bloom::P;
using native_bloom::OfflineSuite;
using native_bloom::threshold::AuthKeys;
using native_bloom::threshold::Policy;
constexpr size_t key_words = 2 * D;
constexpr size_t coin_words = key_words + 2 * D;
constexpr size_t factor_words = 8 * D;
constexpr size_t column_words = 16 * D;
constexpr size_t workers = 4;
constexpr std::string_view cover_domain = "SparkPQ/shielded/cover/v6";
constexpr std::string_view factor_domain = "SparkPQ/shielded/v6/Hc";
using CoinPart = std::array<uint16_t, coin_words>;
using Factors = std::array<uint16_t, factor_words>;
using Dots = std::array<std::array<uint16_t, 8>, 8>;
static_assert(member::rows == 16);

void require(bool ok, const char* why) {
    if (!ok) throw std::invalid_argument(why);
}

template<class F> void ranges(size_t count, F f) {
    if (count < 4096) {
        f(0, count);
        return;
    }
    std::array<std::exception_ptr, workers> errors{};
    {
        std::vector<std::jthread> threads;
        for (size_t j = 0; j < workers; ++j) {
            threads.emplace_back([&, j] {
                try { f(count*j/workers, count*(j+1)/workers); }
                catch (...) { errors[j] = std::current_exception(); }
            });
        }
    }
    for (const auto& error : errors) if (error) std::rethrow_exception(error);
}

void le16(uint8_t* out, uint16_t value) {
    out[0] = uint8_t(value);
    out[1] = uint8_t(value >> 8);
}

uint16_t word(const uint8_t* p) {
    return p[0] + (uint16_t(p[1]) << 8);
}

uint8_t digit(size_t index, size_t part) {
    return uint8_t(index >> (8*part));
}

Seed seed(uint8_t label, uint8_t part, uint8_t value) {
    constexpr std::string_view domain = "SparkPQ/shielded/v6/benchmark/digits";
    Bytes msg(domain.begin(), domain.end());
    msg.insert(msg.end(), {label, part, value});
    Seed out{};
    bloom::Shake256(msg).squeeze(out);
    return out;
}

// The three digits fill disjoint portions of every binary witness. Thus their
// public matrix images add to a genuine full opening, including the *same*
// blind in the tracking image and both commitment rows.
template<class Packed>
Packed witness_part(uint8_t label, uint8_t part, uint8_t value) {
    Packed result{};
    const size_t lo = result.size() * part / 3;
    const size_t hi = result.size() * (part + 1) / 3;
    bloom::Shake256(seed(label, part, value)).squeeze(std::span(result).subspan(lo, hi-lo));
    return result;
}

struct Catalogue {
    std::array<std::array<CoinPart, 256>, 3> parts{};
    std::array<Policy, 256> roles;

    explicit Catalogue(const OfflineSuite& suite) {
        const auto baseline = values::commit({0, 0, {}});
        std::array<Coeffs, 3> master_roles;
        for (size_t r = 0; r < 3; ++r) master_roles[r] = suite.master(seed(4, r, 0)).pk;
        for (size_t v = 0; v < 256; ++v) {
            for (size_t r = 0; r < 3; ++r) {
                const auto address = suite.diversify(master_roles[r], seed(5, r, v));
                roles[v][r] = suite.diversify(address, seed(6, r, v));
            }
            for (size_t j = 0; j < 3; ++j) {
                const auto spending = witness_part<member::SpendKey>(0, j, v);
                const auto nullifier = witness_part<member::NullifierKey>(1, j, v);
                const auto del = witness_part<member::Diversifier>(2, j, v);
                const auto blind = witness_part<values::Blind>(3, j, v);
                const auto master = member::master_image(suite, spending, nullifier);
                const auto addr = member::address_image(suite, master, del);
                const auto key = member::note_image(suite, addr, blind);
                const auto cm = values::commit({uint8_t(j ? 0 : v%3), j ? 0 : v+1, blind});
                auto& part = parts[j][v];
                std::copy(key.begin(), key.end(), part.begin());
                for (size_t c = 0; c < 2*D; ++c) {
                    const auto constant = j ? word(baseline.data()+2*c) : 0;
                    part[key_words+c] = (word(cm.data()+2*c) + P - constant) % P;
                }
            }
        }
    }

    CoinPart coin(size_t index) const {
        const auto& a = parts[0][digit(index, 0)];
        const auto& b = parts[1][digit(index, 1)];
        const auto& c = parts[2][digit(index, 2)];
        CoinPart result;
        for (size_t i = 0; i < result.size(); ++i) result[i] = (uint32_t(a[i])+b[i]+c[i]) % P;
        return result;
    }

    FundedCoin header(size_t index) const {
        const auto part = coin(index);
        FundedCoin note;
        note.coin.key.assign(part.begin(), part.begin()+key_words);
        std::copy(part.begin()+key_words, part.end(), note.coin.commitment.begin());
        note.roles = roles[digit(index, 0)];
        return note;
    }
};

class Xof {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
public:
    void run(std::span<const uint8_t> message, std::span<uint8_t> result) {
        require(ctx && EVP_DigestInit_ex(ctx.get(), EVP_shake256(), nullptr) == 1 &&
                EVP_DigestUpdate(ctx.get(), message.data(), message.size()) == 1 &&
                EVP_DigestFinalXOF(ctx.get(), result.data(), result.size()) == 1, "benchmark SHAKE256 failure");
    }
};

// Keep the 16-GiB H_c table implicit. The common sampler path squeezes spare
// candidates in one OpenSSL call. The fallback replays the infinite XOF stream
// from its start if that prefix happens to contain too many rejected samples.
class FactorSampler {
    Xof xof;
    std::array<uint8_t, factor_domain.size() + 2*coin_words> preimage{};
public:
    FactorSampler() { std::copy(factor_domain.begin(), factor_domain.end(), preimage.begin()); }

    Factors operator()(const CoinPart& coin) {
        for (size_t i = 0; i < coin.size(); ++i) le16(preimage.data()+factor_domain.size()+2*i, coin[i]);
        std::array<uint8_t, 2*(factor_words+16)> block;
        xof.run(preimage, block);
        Factors values;
        size_t n = 0;
        auto consume = [&](std::span<const uint8_t> bytes) {
            for (size_t i = 0; i < bytes.size() && n < values.size(); i+=2) {
                const auto a = word(bytes.data()+i);
                if (a < P) values[n++] = a;
            }
        };
        consume(block);
        if (n < values.size()) {
            n = 0;
            bloom::Shake256 full(preimage);
            do {
                full.squeeze(block);
                consume(block);
            } while (n < values.size());
        }
        return values;
    }
};

uint16_t dot(std::span<const uint16_t> a, std::span<const uint16_t> b) {
    uint64_t acc = 0;
    for (size_t i = 0; i < a.size(); ++i) acc += uint64_t(a[i])*b[i];
    return acc % P;
}

template<class Words> uint64_t prefix(const Words& words) {
    uint64_t result = 0;
    for (size_t j = 0; j < 4; ++j) result |= uint64_t(words[j]) << (16*j);
    return result;
}
}

struct Population::Data {
    size_t count;
    std::vector<FundedCoin> real;
    std::vector<Coeffs> real_factors;
    Catalogue catalogue;
    Seed digest{};

    Data(const OfflineSuite& suite, const std::vector<FundedCoin>& base, unsigned k):
        count(member::capacity(k)), real(base), catalogue(suite) {
        require(!base.empty() && base.size()<=count, "invalid wallet prefix in scale fixture");
        for (const auto& note : base) real_factors.push_back(member::factors(note));
        Bytes leaves(cover_domain.size()+8+count*32);
        std::copy(cover_domain.begin(), cover_domain.end(), leaves.begin());
        for (size_t i = 0; i < 8; ++i) leaves[cover_domain.size()+i] = uint8_t(uint64_t(count) >> (8*i));
        auto* hashes = leaves.data()+cover_domain.size()+8;
        std::vector<uint64_t> keys(count), commitments(count);
        ranges(count, [&](size_t lo, size_t hi) {
            Xof hash;
            std::array<uint8_t, 2*(coin_words + 3*key_words)> encoded;
            for (size_t i = lo; i < hi; ++i) {
                if (i < real.size()) {
                    const auto& n = real[i];
                    keys[i] = prefix(n.coin.key);
                    commitments[i] = prefix(n.coin.commitment);
                    const auto h = member::header_fingerprint(n);
                    std::copy(h.begin(), h.end(), hashes+32*i);
                    continue;
                }
                const auto coin = catalogue.coin(i);
                keys[i] = prefix(coin);
                commitments[i] = prefix(std::span(coin).subspan(key_words));
                for (size_t j = 0; j < coin_words; ++j) le16(encoded.data()+2*j, coin[j]);
                size_t pos = 2*coin_words;
                for (const auto& role : catalogue.roles[digit(i, 0)]) {
                    for (auto value : role) {
                        le16(encoded.data()+pos, value);
                        pos += 2;
                    }
                }
                hash.run(encoded, {hashes+32*i, 32});
            }
        });
        for (auto* list : {&keys, &commitments}) {
            std::sort(list->begin(), list->end());
            require(std::adjacent_find(list->begin(), list->end()) == list->end(),
                    "repeated four-word key or commitment prefix in benchmark");
        }
        Xof{}.run(leaves, digest);
    }
};

struct Population::Source : bloom::RingSource {
    std::shared_ptr<const Data> data;
    values::Commitment fresh;
    AuthKeys auth;

    Source(std::shared_ptr<const Data> population, const values::Commitment& value, const AuthKeys& keys):
        data(std::move(population)), fresh(value), auth(keys) {}
    size_t columns() const override { return 8*data->count; }

    std::vector<uint16_t> first_fold(std::span<const uint16_t> phi) const override {
        require(phi.size() == 8*column_words, "v6 scale matrix challenge dimensions");
        const auto& db = data->catalogue;
        std::array<std::array<Dots,256>,3> partial{};
        const Coeffs zeros(factor_words);
        for (size_t v = 0; v < 256; ++v) {
            auto n = db.header(v);
            const auto& low = db.parts[0][v];
            n.coin.key.assign(low.begin(), low.begin()+key_words);
            std::copy(low.begin()+key_words, low.end(), n.coin.commitment.begin());
            for (size_t band = 0; band < 8; ++band) {
                const auto col = member::column(n, zeros, fresh, auth, band);
                for (size_t row = 0; row < 8; ++row)
                    partial[0][v][row][band] = dot(phi.subspan(row*column_words,column_words), col);
            }
            for (size_t part=1; part<3; ++part) {
                for (size_t row=0; row<8; ++row)
                    partial[part][v][row].fill(dot(phi.subspan(row*column_words,coin_words),db.parts[part][v]));
            }
        }

        std::vector<uint16_t> out(data->count*D);
        ranges(data->count, [&](size_t lo, size_t hi) {
            FactorSampler sample;
            for (size_t i = lo; i < hi; ++i) {
                auto* y = out.data()+i*D;
                if (i < data->real.size()) {
                    for (size_t band=0; band<8; ++band) {
                        const auto c = member::column(data->real[i],data->real_factors[i],fresh,auth,band);
                        for (size_t row=0;row<8;++row) y[8*row+band] = dot(phi.subspan(row*column_words,column_words),c);
                    }
                    continue;
                }
                const auto h = sample(db.coin(i));
                const auto& a = partial[0][digit(i,0)];
                const auto& b = partial[1][digit(i,1)];
                const auto& c = partial[2][digit(i,2)];
                for (size_t row=0;row<8;++row) {
                    const uint32_t sum = dot(phi.subspan(row*column_words+coin_words,factor_words),h)
                                       + b[row][0] + c[row][0];
                    for (size_t band=0;band<8;++band) y[8*row+band] = (sum+a[row][band])%P;
                }
            }
        });
        return out;
    }
};

Population::Population(const OfflineSuite& suite,const std::vector<FundedCoin>& base,unsigned k):
    data_(std::make_shared<Data>(suite,base,k)) {}
size_t Population::size() const { return data_->count; }
const Seed& Population::digest() const { return data_->digest; }
FundedCoin Population::header(size_t index) const {
    require(index<size(),"benchmark index out of range");
    return index<data_->real.size() ? data_->real[index] : data_->catalogue.header(index);
}
bloom::Ring Population::ring(const values::Commitment& fresh,const AuthKeys& keys) const {
    if (size()==8) {
        std::vector<FundedCoin> ledger;
        for (size_t i=0;i<size();++i) ledger.push_back(header(i));
        return member::ring(ledger,fresh,keys);
    }
    bloom::Ring result{column_words,{}};
    result.source=std::make_shared<Source>(data_,fresh,keys);
    return result;
}
}
