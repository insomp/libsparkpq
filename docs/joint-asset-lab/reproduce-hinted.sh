#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
src=$(realpath "$here/../../experiments/native_bloom")
packed=$(realpath "${1:?pinned packed engine checkout}")
bloom=$(realpath "${2:?reviewed BLOOM checkout}")
out=$(realpath -m "${3:?new public results directory}")
test "$(git -C "$packed" rev-parse HEAD)" = 8c5885de51ee6616772f61934f8b07ee5652a56e
python3 "$packed/experiments/native_bloom/prepare.py" "$bloom" --check
mkdir -- "$out"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cmake -S "$packed" -B "$work/build" -DCMAKE_BUILD_TYPE=Release -DSPARKPQ_BUILD_NATIVE_BLOOM=ON -DSPARKPQ_BUILD_DURABLE_STATE=OFF -DSPARKPQ_BUILD_PQ_WALLET=OFF -DSPARKPQ_BLOOM_SOURCE_DIR="$bloom"
cmake --build "$work/build" --target sparkpq_bloom_experiment --parallel "${BUILD_JOBS:-2}"
native="$work/build/experiments/native_bloom"
"${CXX:-c++}" -std=c++20 -O3 -pthread -DSPARKPQ_JOINT_HINTED -I"$native/generated/include" "$src/joint_asset_lab.cpp" "$src/joint_asset_lab_tool.cpp" "$native/libsparkpq_bloom_experiment.a" -o "$work/tool"
"$work/tool" "$out/fixtures" "${4:-v2}" "${5:-1}" | tee "$out/benchmark.csv"
