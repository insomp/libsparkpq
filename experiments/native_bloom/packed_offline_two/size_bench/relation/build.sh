#!/usr/bin/env bash
# Build a comparison binary using the same sources as the funded rank-8 test.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
source_checkout=${1:?pinned packed checkout}
generated_build=${2:?matching native_bloom build subdirectory}
offline=${3:?packed_offline_two driver directory}
out=${4:?fresh output directory}
mkdir "$out"
cp "$source_checkout/experiments/native_bloom/packed_module_bench.cpp" "$out/packed_bench_with_wallet.inc"
patch --batch --fuzz=0 "$out/packed_bench_with_wallet.inc" < "$offline/wallet_fixture.patch"
patch --batch --fuzz=0 "$out/packed_bench_with_wallet.inc" < "$here/bounded-wallet.patch"
cp "$offline/packed_two.cpp" "$out/packed_two.cpp"
patch --batch --fuzz=0 "$out/packed_two.cpp" < "$here/bounded-verifier.patch"
for suite in original bounded; do
    compact=0
    if [[ "$suite" == bounded ]]; then compact=1; fi
    "${CXX:-c++}" -std=c++20 -O3 -DNDEBUG -pthread -I"$offline" -I"$generated_build/generated/include" \
        -I"$source_checkout/experiments/native_bloom" -DSPARKPQ_COMPACT_ROUNDING="$compact" \
        "$out/packed_two.cpp" "$generated_build/libsparkpq_bloom_experiment.a" -o "$out/$suite"
done
