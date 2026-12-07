#!/usr/bin/env bash
set -euo pipefail
checkout=${1:?pinned packed checkout}
native_build=${2:?matching built experiment directory}
offline=${3:?offline two driver folder}
bounded_build=${4:?bounded build directory containing patched sources}
out=${5:?fresh output directory}
here=$(cd -- "$(dirname -- "$0")" && pwd)
mkdir "$out"
cp "$bounded_build/packed_two.cpp" "$bounded_build/packed_bench_with_wallet.inc" "$out/"
patch --batch --fuzz=0 "$out/packed_bench_with_wallet.inc" < "$here/ordinary-wallet.patch"
patch --batch --fuzz=0 "$out/packed_two.cpp" < "$here/ordinary-verifier.patch"
"${CXX:-c++}" -std=c++20 -O3 -DNDEBUG -pthread -DSPARKPQ_COMPACT_ROUNDING=1 \
    -I"$offline" -I"$native_build/generated/include" -I"$checkout/experiments/native_bloom" \
    "$out/packed_two.cpp" "$native_build/libsparkpq_bloom_experiment.a" -o "$out/adaptive"
