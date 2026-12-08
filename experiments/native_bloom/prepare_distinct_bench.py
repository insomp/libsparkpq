"""Install standalone synthetic-cover routines after prepare_periodic_bench."""
from pathlib import Path
import sys


def prepare(generated):
    dest = Path(generated)
    local = Path(__file__).resolve().parent

    def edit(file, old, new):
        path = dest / file
        text = path.read_text()
        if text.count(old) != 1:
            raise ValueError(f"Unexpected distinct-cover source in {file}")
        path.write_text(text.replace(old, new))

    edit("include/bloom/arith.h", "#include <span>", "#include <span>\n#include <memory>")
    edit("include/bloom/arith.h",
         "    std::size_t periodic_count_for_bench{};",
         """    std::size_t distinct_bench_notes{}, distinct_bench_funded{};
    unsigned distinct_recursive_workers=4;
    std::shared_ptr<const std::vector<uint8_t>> distinct_bench_packed{};
    std::size_t periodic_count_for_bench{};""")
    edit("include/bloom/arith.h", "        return periodic_count_for_bench ?",
         "        if (distinct_bench_notes) return 8 * distinct_bench_notes;\n        return periodic_count_for_bench ?")
    edit("include/bloom/arith.h", "void repeat_ring_for_size_bench(Ring& ring, unsigned k);",
         """void repeat_ring_for_size_bench(Ring& ring, unsigned k);
void distinct_note_ring_for_size_bench(Ring&, unsigned k, std::size_t funded_count);
// Override only the synthetic benchmark's post-first-fold worker budget
// on this thread. The active budget is copied into each newly created ring.
class DistinctBenchWorkerScope {
public:
    explicit DistinctBenchWorkerScope(unsigned workers);
    ~DistinctBenchWorkerScope();
    DistinctBenchWorkerScope(const DistinctBenchWorkerScope&)=delete;
    DistinctBenchWorkerScope& operator=(const DistinctBenchWorkerScope&)=delete;
private:
    unsigned previous_;
};
std::vector<uint16_t> fold_step_with_workers(std::span<const uint16_t>,
    std::span<const uint16_t>, std::size_t, unsigned);
Ring materialize_distinct_size_bench(const Ring&); // bounded dense conformance reference""")
    # Give the distinct profile a per-call budget for dense recursion. The
    # ordinary BLOOM fold functions keep their existing thread-count setting.
    edit("src/arith.cpp", "void parallel_for(std::size_t n, const F& f) {",
         "void parallel_for(std::size_t n, unsigned workers, const F& f) {")
    edit("src/arith.cpp", "std::min<std::size_t>(fold_threads, n / 512 + 1)",
         "std::min<std::size_t>(workers, n / 512 + 1)")
    edit("src/arith.cpp", "std::vector<std::thread> pool;", "std::vector<std::jthread> pool;")
    edit("src/arith.cpp", "parallel_for(ncols, [&](std::size_t lo, std::size_t hi)",
         "parallel_for(ncols, fold_threads, [&](std::size_t lo, std::size_t hi)")
    decl="std::vector<uint16_t> fold_step(std::span<const uint16_t> phi, std::span<const uint16_t> cols, std::size_t len)"
    edit("src/arith.cpp", decl+" {", decl+""" {
    return fold_step_with_workers(phi,cols,len,fold_threads);
}

std::vector<uint16_t> fold_step_with_workers(std::span<const uint16_t> phi, std::span<const uint16_t> cols,
        std::size_t len, unsigned workers) {""")
    edit("src/arith.cpp", "parallel_for(M, [&](std::size_t lo, std::size_t hi)",
         "parallel_for(M, workers, [&](std::size_t lo, std::size_t hi)")
    edit("src/lrs.cpp", "void repeat_ring_for_size_bench(Ring& ring, unsigned k) {",
         (local / "distinct_cover.inc").read_text() + "\nvoid repeat_ring_for_size_bench(Ring& ring, unsigned k) {")
    edit("src/lrs.cpp", "    if (ring.periodic_count_for_bench || k > 7",
         "    if (ring.distinct_bench_notes || ring.periodic_count_for_bench || k > 7")
    edit("src/lrs.cpp", "    if (!ring.periodic_count_for_bench) return fold_step(phi, table, width);",
         """    if (ring.distinct_bench_notes && table.data()==ring.coeffs.data())
        return distinct_cover_bench::first_fold(ring,phi);
    if (ring.distinct_bench_notes)
        return fold_step_with_workers(phi, table, width, ring.distinct_recursive_workers);
    if (!ring.periodic_count_for_bench) return fold_step(phi, table, width);""")
    edit("src/lrs.cpp", "    in.reserve(in.size() + ring.coeffs.size() * 2);",
         """    if (ring.distinct_bench_notes) {
        constexpr std::string_view domain="SparkPQ/bench/distinct-policy-notes/v1";
        in.assign(domain.begin(),domain.end());
        for (auto size : {ring.nd, ring.distinct_bench_notes, ring.distinct_bench_funded})
            for (unsigned j=0; j<8; ++j) in.push_back(uint8_t(uint64_t(size) >> (8*j)));
    }
    in.reserve(in.size() + ring.coeffs.size() * 2);""")
    edit("src/lrs.cpp", "#include <algorithm>", "#include <algorithm>\n#include <mutex>\n#include <thread>\n#include <exception>")


if __name__ == "__main__":
    prepare(sys.argv[1])
