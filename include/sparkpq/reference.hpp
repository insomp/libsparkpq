#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace sparkpq {
using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;
using ByteView = std::span<const Byte>;

// RESEARCH ONLY. This is an illustrative arithmetic representation, not a
// claim about the unpublished LRS parameter set or its encoding.
namespace reference {
using Coeff = std::uint32_t;
using Coefficients = std::vector<Coeff>;
struct Shape {
    Coeff modulus{};
    std::size_t degree{}; // power of two, ring Z_p[X]/(X^degree + 1)
    std::size_t rows{};
    std::size_t cols{};
};

class Matrix final {
public:
    // Row-major polynomials, low-degree coefficient first. Throws on invalid
    // shape/noncanonical coefficients. No implicit parameters or RNG.
    Matrix(Shape shape, Coefficients coefficients);
    Matrix(const Matrix&) = default;
    Matrix& operator=(const Matrix&) = delete;
    Matrix(Matrix&&) = delete;
    Matrix& operator=(Matrix&&) = delete;
    const Shape& shape() const noexcept { return shape_; }
    std::span<const Coeff> coefficients() const noexcept { return coefficients_; }
    // Input is cols*degree bytes, one 0/1 coefficient per byte.
    // NOT constant-time: never use real wallet secrets.
    Coefficients multiply_binary(ByteView secret) const;
private:
    Shape shape_;
    Coefficients coefficients_;
};

// Implements the abstract's u = B*s mod p in the above reference ring.
Coefficients derive_tag(const Matrix& B, ByteView secret);
// Optional research model only: pk = A*s. The abstract does not specify KeyGen.
Coefficients model_public_key(const Matrix& A, ByteView secret);
// Research encoding only: four little-endian bytes per canonical coefficient.
Bytes encode_coefficients(std::span<const Coeff> coefficients, Coeff modulus);
std::optional<Coefficients> decode_coefficients(ByteView bytes,
    std::size_t expected_count, Coeff modulus);
} // namespace reference
} // namespace sparkpq
