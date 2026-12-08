"""Add exact periodic first and recursive folds for the funded proof-size experiment.

No serialized spend can request this representation. Callers construct the
period from admitted notes, then explicitly opt into the size benchmark.
"""
from pathlib import Path


def prepare(generated):
    root = Path(generated)

    def replace(path, before, after, count=1):
        target = root / path
        data = target.read_text()
        if data.count(before) != count:
            raise ValueError(f"Unexpected periodic benchmark source at {path}")
        target.write_text(data.replace(before, after))

    replace("include/bloom/arith.h",
            "std::size_t size() const { return nd ? coeffs.size() / nd : 0; }",
            """// Benchmark-only logical count. Ordinary rings use the stored row count.
    std::size_t periodic_count_for_bench{};
    std::size_t size() const {
        return periodic_count_for_bench ? periodic_count_for_bench : (nd ? coeffs.size() / nd : 0);
    }""")
    replace("include/bloom/arith.h", "void set_fold_threads(unsigned n);",
            """void repeat_ring_for_size_bench(Ring& ring, unsigned k);
void set_fold_threads(unsigned n);""")
    replace("src/lrs.cpp", "Seed ring_digest(const Ring& ring) {",
            """void repeat_ring_for_size_bench(Ring& ring, unsigned k) {
    if (ring.periodic_count_for_bench || k > 7 || !ring.nd ||
        ring.coeffs.size() % ring.nd || ring.coeffs.size() / ring.nd != D)
        throw std::invalid_argument("periodic benchmark requires exactly 64 base columns and k in [0,7]");
    if (k) ring.periodic_count_for_bench = std::size_t(D) << (3 * k);
}

// Each recursion group starts on a multiple of the period (64). For
// every stored column r, all eight <phi_i, T[a * M + r]> have the same
// value. The next matrix has the same period, including the final M=64.
static std::vector<uint16_t> bench_or_dense_step(const Ring& ring,
        std::span<const uint16_t> phi, std::span<const uint16_t> table, std::size_t width) {
    if (!ring.periodic_count_for_bench) return fold_step(phi, table, width);
    if (table.size() != D * width || phi.size() != 8 * width)
        throw std::invalid_argument("periodic fold dimensions");
    const auto dots = fold(phi, 8, table, width);
    std::vector<uint16_t> result(D * D);
    for (std::size_t r=0; r<D; ++r)
        for (std::size_t i=0; i<8; ++i)
            std::fill_n(result.begin()+r*D+i*8, 8, dots[i*D+r]);
    return result;
}

Seed ring_digest(const Ring& ring) {""")
    replace("src/lrs.cpp",
            "    in.reserve(4 + ring.coeffs.size() * 2);",
            """    if (ring.periodic_count_for_bench) {
        constexpr std::string_view domain="SparkPQ/bench/periodic-policy-columns/v1";
        in.assign(domain.begin(),domain.end());
        for (auto size : {ring.nd, ring.periodic_count_for_bench})
            for (unsigned j=0; j<8; ++j) in.push_back(uint8_t(uint64_t(size) >> (8*j)));
    }
    in.reserve(in.size() + ring.coeffs.size() * 2);""")
    replace("src/lrs.cpp", "fold_step(C.phi0, ring.coeffs, ring.nd)",
            "bench_or_dense_step(ring, C.phi0, ring.coeffs, ring.nd)", 2)
    replace("src/lrs.cpp", "fold_step(C.phis.back(), T, D)",
            "bench_or_dense_step(ring, C.phis.back(), T, D)", 2)
    replace("src/lrs.cpp", "w[t] = T[(index % M) * D + t];",
            "w[t] = T[(index % (ring.periodic_count_for_bench ? D : M)) * D + t];")


if __name__ == "__main__":
    import sys
    prepare(sys.argv[1])
