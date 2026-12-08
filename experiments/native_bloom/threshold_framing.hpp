#pragma once
#include "threshold_wire.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <span>
#include <stdexcept>
#include <string_view>

namespace sparkpq::native_bloom::threshold::framing {
inline constexpr size_t key_coeffs = 2 * bloom::D;

inline void require(bool ok, const char* reason) {
    if (!ok) throw std::invalid_argument(reason);
}

template<class T>
bool nonzero(const T& a) {
    return std::any_of(a.begin(), a.end(), [](auto x) { return x != 0; });
}

struct Writer {
    Bytes data;

    void raw(std::span<const uint8_t> in) { data.insert(data.end(), in.begin(), in.end()); }

    void header(std::string_view magic) { data.insert(data.end(), magic.begin(), magic.end()); }

    void number(uint64_t value, unsigned width) {
        for (unsigned i = 0; i < width; ++i) data.push_back(uint8_t(value >> (8 * i)));
    }

    void field(std::span<const uint8_t> value, size_t max) {
        require(!value.empty() && value.size() <= max, "threshold field size");
        number(value.size(), 4);
        raw(value);
    }

    template<class T>
    void words(const T& coefficients) {
        for (auto x : coefficients) {
            require(x < bloom::P, "noncanonical coefficient");
            number(x, 2);
        }
    }

    void key(const Coeffs& key) {
        require(key.size() == key_coeffs && nonzero(key), "invalid threshold public key");
        words(key);
    }
};

struct Reader {
    std::span<const uint8_t> data;

    std::span<const uint8_t> take(size_t n) {
        require(n <= data.size(), "truncated threshold frame");
        auto a = data.first(n);
        data = data.subspan(n);
        return a;
    }

    void header(std::string_view expected) {
        auto a = take(expected.size());
        require(std::equal(a.begin(), a.end(), expected.begin()), "threshold frame version");
    }

    uint64_t number(unsigned width) {
        auto a = take(width);
        uint64_t value = 0;
        for (unsigned i = 0; i < width; ++i) value |= uint64_t(a[i]) << (8 * i);
        return value;
    }

    Bytes field(size_t max) {
        uint64_t n = number(4);
        require(n != 0 && n <= max, "threshold field size");
        auto a = take(static_cast<size_t>(n));
        return {a.begin(), a.end()};
    }

    Seed seed() {
        Seed out{};
        auto a = take(out.size());
        std::copy(a.begin(), a.end(), out.begin());
        return out;
    }

    template<class T>
    void words(T& coefficients) {
        for (auto& x : coefficients) {
            auto value = number(2);
            require(value < bloom::P, "noncanonical coefficient");
            x = static_cast<uint16_t>(value);
        }
    }

    Coeffs key() {
        Coeffs out(key_coeffs);
        words(out);
        require(nonzero(out), "zero threshold public key");
        return out;
    }

    void end() const { require(data.empty(), "trailing threshold frame bytes"); }
};

inline Seed digest(const Bytes& bytes) {
    Seed out{};
    bloom::Shake256(bytes).squeeze(out);
    return out;
}

Bytes context_frame(const wire::Context&, std::string_view magic);
wire::Context read_context(const Bytes&, std::string_view magic);
Bytes coin_frame(const FundedCoin&, std::string_view magic);
FundedCoin read_coin(const Bytes&, std::string_view magic);
}
