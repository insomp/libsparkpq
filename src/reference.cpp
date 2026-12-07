#include <sparkpq/reference.hpp>
#include <algorithm>
#include <stdexcept>
#include <utility>

namespace sparkpq::reference {
namespace {
constexpr std::size_t MAX_COEFFS = 1U << 22;
constexpr std::uint64_t MAX_WORK = std::uint64_t{1} << 28;
bool valid_modulus(Coeff p) { return p >= 2 && p <= 0x7fffffffU; }
void check_shape(const Shape& s) {
    if (!valid_modulus(s.modulus) || s.degree == 0 || s.degree > 4096 ||
        (s.degree & (s.degree - 1)) != 0 || s.rows == 0 || s.rows > 1024 ||
        s.cols == 0 || s.cols > 1024) {
        throw std::invalid_argument("unsupported reference matrix shape");
    }
    const auto cells = std::uint64_t{s.rows} * s.cols * s.degree;
    if (cells > MAX_COEFFS || cells * s.degree > MAX_WORK)
        throw std::invalid_argument("reference arithmetic resource limit");
}
}
Matrix::Matrix(Shape shape, Coefficients coefficients)
    : shape_(shape), coefficients_(std::move(coefficients)) {
    check_shape(shape_);
    if (coefficients_.size() != shape_.rows * shape_.cols * shape_.degree ||
        std::any_of(coefficients_.begin(), coefficients_.end(),
            [&](Coeff c) { return c >= shape_.modulus; })) {
        throw std::invalid_argument("invalid or noncanonical matrix coefficients");
    }
}
Coefficients Matrix::multiply_binary(ByteView secret) const {
    const auto [p, d, rows, cols] = shape_;
    if (secret.size() != cols * d ||
        std::any_of(secret.begin(), secret.end(), [](Byte c) { return c > 1; }))
        throw std::invalid_argument("invalid binary witness");
    Coefficients out(rows * d, 0);
    for (std::size_t r = 0; r < rows; ++r) {
        for (std::size_t c = 0; c < cols; ++c) {
            const std::size_t off = (r * cols + c) * d;
            for (std::size_t i = 0; i < d; ++i) {
                for (std::size_t j = 0; j < d; ++j) {
                    const auto product = std::uint64_t{coefficients_[off + i]} * secret[c * d + j];
                    const bool wraps = i + j >= d;
                    const std::size_t k = r * d + (i + j) % d;
                    const auto term = wraps ? std::uint64_t{p} - product : product;
                    out[k] = static_cast<Coeff>((out[k] + term) % p);
                }
            }
        }
    }
    return out;
}
Coefficients derive_tag(const Matrix& B, ByteView secret) { return B.multiply_binary(secret); }
Coefficients model_public_key(const Matrix& A, ByteView secret) { return A.multiply_binary(secret); }
Bytes encode_coefficients(std::span<const Coeff> coeffs, Coeff p) {
    if (!valid_modulus(p) || coeffs.size() > MAX_COEFFS)
        throw std::invalid_argument("unsupported encoding parameters");
    Bytes out;
    out.reserve(coeffs.size() * 4);
    for (const auto c : coeffs) {
        if (c >= p) throw std::invalid_argument("noncanonical coefficient");
        for (unsigned i = 0; i < 4; ++i) out.push_back(static_cast<Byte>(c >> (i * 8)));
    }
    return out;
}
std::optional<Coefficients> decode_coefficients(ByteView bytes, std::size_t n, Coeff p) {
    if (!valid_modulus(p) || n > MAX_COEFFS || bytes.size() != n * 4) return std::nullopt;
    Coefficients out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        Coeff c = 0;
        for (unsigned j = 0; j < 4; ++j) c |= Coeff{bytes[i * 4 + j]} << (j * 8);
        if (c >= p) return std::nullopt;
        out.push_back(c);
    }
    return out;
}
} // namespace sparkpq::reference
