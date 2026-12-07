#!/usr/bin/env bash
# Invoked by the parent reproduction script after verified dependency builds.
set -euo pipefail
work=${1:?private temporary build root}
result=${2:?fresh public results root}
level=${3:?recursion level}
threads=${4:?thread count}
here=$(cd -- "$(dirname -- "$0")" && pwd)
offline=$(cd -- "$here/.." && pwd)
packed="$work/packed"
native_build="$work/packed-build/experiments/native_bloom"
build="$work/variants"
recover_build="$work/reconstruction-tools"
wallet="$work/native_notes"
private="$work/receipts"
public="$result/fixture"
mkdir "$public" "$result/frames"
python3 "$here/relation/check_rounding.py" > "$result/rounding.log"
python3 "$here/ordinary/check_public_buckets.py" > "$result/buckets.log"
bash "$here/relation/build.sh" "$packed" "$native_build" "$offline" "$build"
"${CXX:-c++}" -std=c++20 -O3 "$here/codec/compact.cpp" -o "$work/compact"

suites=(original bounded adaptive)
bash "$here/ordinary/build_adaptive.sh" "$packed" "$native_build" "$offline" "$build" "$work/ordinary-build"
bash "$here/reconstruction/build.sh" "$packed" "$native_build" "$offline" "$build" "$here/codec" "$recover_build" "$work/ordinary-build"
declare -A prover=([original]="$build/original" [bounded]="$build/bounded" [adaptive]="$work/ordinary-build/adaptive")

"$wallet" make "$private" | tee "$result/wallet.log"
for name in chain.pub suite.pub matrix.bin funding.public native-funding-root.pub ring.bin out0.pub out1.pub; do
    cp -- "$private/$name" "$public/$name"
done
"$wallet" check "$private" "$public/out0.pub" "$public/out1.pub" | tee "$result/payees.log"
# Every relation signs the exact same funded notes and public destinations.
# Each proof gets independent private proving randomness from the OS.
for suite in "${suites[@]}"; do
    dest="$result/frames/$suite"
    mkdir -p "$dest/legacy"
    "${prover[$suite]}" prove "$private" "$dest/legacy" "$level" "$threads" | tee "$result/prove-$suite.log"
done
rm -rf -- "$private"
"$wallet" public-check "$public" | tee "$result/funding.log"
for suite in "${suites[@]}"; do
    dest="$result/frames/$suite"
    python3 "$here/frames.py" "$work/compact" "$suite" "$level" "$dest" > "$result/codec-$suite.csv"
    # The same process handles stock and recovered proofs because the bytes match.
    "${prover[$suite]}" verify "$public" "$dest/restored" "$level" "$threads" | tee "$result/verify-$suite.log"
    "$recover_build/$suite" roundtrip "$public" "$dest/legacy" "$dest/derived" "$level" "$threads" 1 | tee "$result/derived-$suite.log"
done
python3 "$here/report.py" "$result" "$level"
cat "$result/comparison.csv"
