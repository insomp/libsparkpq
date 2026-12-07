#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
repo=${1:?packed checkout}
native=${2:?generated native_bloom build directory}
offline=${3:?offline experiment source directory}
relation=${4:?compiled comparison directory holding generated packed_two.cpp and packed_bench_with_wallet.inc}
codec=${5:?compact_codec.hpp directory}
out=${6:?new output directory}
mkdir "$out"
cp "$native/generated/src/lrs.cpp" "$out/lrs.cpp"
patch --batch --fuzz=0 "$out/lrs.cpp" <"$here/reconstruction.patch"
python3 "$here/prepare_driver.py" "$relation/packed_two.cpp" "$out/public_statement.inc"
flags=(-O3 -ffp-contract=off -DNDEBUG -std=c++20 -pthread -I"$native/generated/include"
       -I"$offline" -I"$codec" -I"$repo/experiments/native_bloom")
"${CXX:-c++}" "${flags[@]}" -c "$out/lrs.cpp" -o "$out/lrs.o"
for suite in original bounded; do
  compact=0
  [[ "$suite" != bounded ]] || compact=1
  "${CXX:-c++}" -I"$out" -I"$relation" "${flags[@]}" -DSPARKPQ_COMPACT_ROUNDING="$compact" "$here/replay.cpp" "$out/lrs.o" \
    "$native/libsparkpq_bloom_experiment.a" -o "$out/$suite"
done
if (( $# >= 7 )); then
  adaptive=$7
  mkdir "$out/adaptive-driver"
  cp "$adaptive/packed_bench_with_wallet.inc" "$out/adaptive-driver/"
  python3 "$here/prepare_driver.py" "$adaptive/packed_two.cpp" "$out/adaptive-driver/public_statement.inc"
  "${CXX:-c++}" -I"$out/adaptive-driver" "${flags[@]}" -DSPARKPQ_COMPACT_ROUNDING=1 "$here/replay.cpp" "$out/lrs.o" \
    "$native/libsparkpq_bloom_experiment.a" -o "$out/adaptive"
fi
