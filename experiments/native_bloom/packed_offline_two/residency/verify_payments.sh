#!/usr/bin/env bash
# Run the resident-ring counters on proofs from the two-payment experiment.
set -euo pipefail
if (( $# < 4 || $# > 5 )); then
    echo 'Usage: verify_payments.sh PACKED_CHECKOUT PACKED_NATIVE_BUILD PUBLIC_RESULTS_DIR LEVEL [THREADS]' >&2
    exit 2
fi
source_dir=$(cd -- "$1/experiments/native_bloom" && pwd)
build_dir=$(cd -- "$2" && pwd)
records=$(cd -- "$3" && pwd)
level=$4
threads=${5:-4}
here=$(cd -- "$(dirname -- "$0")" && pwd)
project=$(cd -- "$here/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp "$source_dir/packed_module_bench.cpp" "$work/packed_bench_with_wallet.inc"
patch --batch --fuzz=0 "$work/packed_bench_with_wallet.inc" < "$project/wallet_fixture.patch"
shake=_ZN5bloom8Shake128C1ESt4spanIKhLm18446744073709551615EE
verify=_ZN5bloom6verifyERKNS_12PublicParamsERKNS_4RingERKSt5arrayIhLm32EERKSt6vectorIhSaIhEERKNS_9SignatureE
"${CXX:-c++}" -std=c++20 -O3 -DNDEBUG -pthread \
  -I"$work" -I"$build_dir/generated/include" -I"$source_dir" \
  -DSHAKE_CTOR="$shake" -DVERIFY_SYMBOL="$verify" "$here/residency_probe.cpp" \
  "$project/packed_two.cpp" "$build_dir/libsparkpq_bloom_experiment.a" \
  -Wl,--wrap="$shake" -Wl,--wrap="$verify" -o "$work/probe"
"$work/probe" verify "$records/fixture" "$records/proofs" "$level" "$threads"
