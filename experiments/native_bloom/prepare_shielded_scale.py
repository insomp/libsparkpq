"""Add an in-memory public-ring provider to the benchmark prover's first fold."""
from pathlib import Path


def prepare(dest):
    def edit(path, a, b):
        path = Path(dest) / path
        src = path.read_text()
        if src.count(a) != 1:
            raise ValueError(f"Unexpected source at {path}")
        path.write_text(src.replace(a, b))

    edit("include/bloom/arith.h", "struct Ring {", """class RingSource {
public:
    virtual ~RingSource() = default;
    virtual std::size_t columns() const = 0;
    virtual std::vector<uint16_t> first_fold(std::span<const uint16_t>) const = 0;
};
struct Ring {""")
    edit("include/bloom/arith.h", "    std::size_t size() const {", """    std::shared_ptr<const RingSource> source{};
    std::size_t size() const {
        if (source) return source->columns();""")
    edit("src/lrs.cpp", "    if (ring.distinct_bench_notes && table.data()==ring.coeffs.data())",
         """    if (ring.source) {
        if (table.empty()) return ring.source->first_fold(phi);
        return fold_step_with_workers(phi, table, width, 4);
    }
    if (ring.distinct_bench_notes && table.data()==ring.coeffs.data())""")
    edit("src/lrs.cpp", "Seed ring_digest(const Ring& ring) {", """Seed ring_digest(const Ring& ring) {
    if (ring.source) throw std::invalid_argument("source requires explicit authenticated ring digest");""")
