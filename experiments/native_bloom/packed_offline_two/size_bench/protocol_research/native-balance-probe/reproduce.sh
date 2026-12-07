#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
packed=$(realpath "${1:?path to pinned libsparkpq checkout}")
upstream=$(realpath "${2:?path to pinned bloom-lrs checkout}")
result=$(realpath -m "${3:?fresh result directory}")
test "$(git -C "$packed" rev-parse HEAD)" = 8c5885de51ee6616772f61934f8b07ee5652a56e
python3 "$packed/experiments/native_bloom/prepare.py" "$upstream" --check
mkdir -- "$result"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
if [[ -n "${PACKED_CMAKE_BUILD:-}" ]]; then
    cmake_build=$(realpath "$PACKED_CMAKE_BUILD")
else
    cmake_build="$work/build"
    cmake -S "$packed" -B "$cmake_build" -DCMAKE_BUILD_TYPE=Release \
        -DSPARKPQ_BUILD_NATIVE_BLOOM=ON -DSPARKPQ_BUILD_DURABLE_STATE=OFF \
        -DSPARKPQ_BUILD_PQ_WALLET=OFF "-DSPARKPQ_BLOOM_SOURCE_DIR=$upstream"
    cmake --build "$cmake_build" --target sparkpq_bloom_experiment --parallel "${BUILD_JOBS:-2}"
fi
native="$cmake_build/experiments/native_bloom"
"${CXX:-c++}" -std=c++20 -O3 -DNDEBUG -pthread "-I$native/generated/include" \
    "$here/balance.cpp" "$native/libsparkpq_bloom_experiment.a" -o "$work/balance"
python3 "$here/replay.py" "$work/balance" "$result"
