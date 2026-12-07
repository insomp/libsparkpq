#!/usr/bin/env bash
# Invoked by the authenticated parent reproduction script.
set -euo pipefail
work=${1:?private temporary build root}
result=${2:?fresh public results directory}
level=${3:?recursion level}
threads=${4:?threads}
case "$level" in [0-6]) ;; *) echo "level must be 0 through 6" >&2; exit 2 ;; esac
here=$(cd -- "$(dirname -- "$0")" && pwd)
offline=$(cd -- "$here/../.." && pwd)
packed="$work/packed"
native="$work/packed-build/experiments/native_bloom"
driver_src="$work/hint-variant"
private="$work/hint-receipts"
public="$result/fixture"
mkdir "$driver_src" "$public"
# Only the bounded-rounding driver sources are required for this ablation.
cp "$packed/experiments/native_bloom/packed_module_bench.cpp" "$driver_src/packed_bench_with_wallet.inc"
patch --batch --fuzz=0 "$driver_src/packed_bench_with_wallet.inc" < "$offline/wallet_fixture.patch"
patch --batch --fuzz=0 "$driver_src/packed_bench_with_wallet.inc" < "$here/../relation/bounded-wallet.patch"
cp "$offline/packed_two.cpp" "$driver_src/packed_two.cpp"
patch --batch --fuzz=0 "$driver_src/packed_two.cpp" < "$here/../relation/bounded-verifier.patch"
patch --batch --fuzz=0 "$driver_src/packed_two.cpp" < "$here/hint-driver.patch"
cp "$native/generated/src/lrs.cpp" "$driver_src/lrs.cpp"
patch --batch --fuzz=0 "$driver_src/lrs.cpp" < "$here/hint-native.patch"

"${CXX:-c++}" -std=c++20 -O3 -ffp-contract=off -DNDEBUG -pthread -DSPARKPQ_COMPACT_ROUNDING=1 \
  -I"$native/generated/include" -I"$offline" -I"$packed/experiments/native_bloom" \
  "$driver_src/packed_two.cpp" "$driver_src/lrs.cpp" "$native/libsparkpq_bloom_experiment.a" -o "$driver_src/driver"

"$work/native_notes" make "$private" | tee "$result/wallet.log"
for name in chain.pub suite.pub matrix.bin funding.public native-funding-root.pub ring.bin out0.pub out1.pub; do
    cp "$private/$name" "$public/$name"
done
"$work/native_notes" check "$private" "$public/out0.pub" "$public/out1.pub" | tee "$result/payees.log"
for drop in 6 8 10; do
    dir="$result/d$drop"
    mkdir "$dir"
    "$driver_src/driver" prove "$private" "$dir" "$level" "$threads" "$drop" >"$dir/prove.log" 2>"$dir/norm.log"
done
rm -rf -- "$private"
"$work/native_notes" public-check "$public" | tee "$result/funding.log"
for drop in 6 8 10; do
    dir="$result/d$drop"
    "$driver_src/driver" verify "$public" "$dir" "$level" "$threads" "$drop" | tee "$dir/verify.log"
done
python3 "$here/report.py" "$result" "$level"
