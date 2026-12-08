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
    std::shared_ptr<const std::vector<uint8_t>> distinct_bench_packed{};
    std::size_t periodic_count_for_bench{};""")
    edit("include/bloom/arith.h", "        return periodic_count_for_bench ?",
         "        if (distinct_bench_notes) return 8 * distinct_bench_notes;\n        return periodic_count_for_bench ?")
    edit("include/bloom/arith.h", "void repeat_ring_for_size_bench(Ring& ring, unsigned k);",
         """void repeat_ring_for_size_bench(Ring& ring, unsigned k);
void distinct_note_ring_for_size_bench(Ring&, unsigned k, std::size_t funded_count);
Ring materialize_distinct_size_bench(const Ring&); // bounded dense conformance reference""")
    edit("src/lrs.cpp", "void repeat_ring_for_size_bench(Ring& ring, unsigned k) {",
         (local / "distinct_cover.inc").read_text() + "\nvoid repeat_ring_for_size_bench(Ring& ring, unsigned k) {")
    edit("src/lrs.cpp", "    if (ring.periodic_count_for_bench || k > 7",
         "    if (ring.distinct_bench_notes || ring.periodic_count_for_bench || k > 7")
    edit("src/lrs.cpp", "    if (!ring.periodic_count_for_bench) return fold_step(phi, table, width);",
         """    if (ring.distinct_bench_notes && table.data()==ring.coeffs.data())
        return distinct_cover_bench::first_fold(ring,phi);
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
