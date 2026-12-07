#!/usr/bin/env bash
set -euo pipefail
repo=${1:?libsparkpq checkout}
built=${2:?native_bloom build directory}
destination=${3:?new work directory}
k=${4:-5}
budget=${5:-3}
threads=${6:-4}
here=$(cd -- "$(dirname -- "$0")" && pwd)
mkdir -- "$destination"
destination=$(cd -- "$destination" && pwd)
shake=_ZN5bloom8Shake128C1ESt4spanIKhLm18446744073709551615EE
verify=_ZN5bloom6verifyERKNS_12PublicParamsERKNS_4RingERKSt5arrayIhLm32EERKSt6vectorIhSaIhEERKNS_9SignatureE
c++ -std=c++20 -O3 -DNDEBUG -pthread -I"$built/generated/include" -I"$repo/experiments/native_bloom" \
  -DSHAKE_CTOR="$shake" -DVERIFY_SYMBOL="$verify" "$here/residency_probe.cpp" \
  "$repo/experiments/native_bloom/packed_module_bench.cpp" "$built/libsparkpq_bloom_experiment.a" \
  -Wl,--wrap="$shake" -Wl,--wrap="$verify" -o "$destination/probe"
"$destination/probe" "$k" "$threads" "$budget" 8 > "$destination/stock_with_hooks.csv" 2> "$destination/verify.log"
cat "$destination/verify.log"
