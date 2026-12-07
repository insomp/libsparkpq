#!/usr/bin/env bash
# Build both pinned cryptographic libraries, then move only public evidence into the replay.
set -euo pipefail
umask 077
if (( $# < 1 || $# > 3 )) || [[ ${3:---size-bench} != --size-bench && ${3:-} != --hint-ablation ]]; then
    echo "Usage: $0 NEW_PUBLIC_RESULTS_DIRECTORY [RECURSION_LEVEL_0_TO_6] [--size-bench|--hint-ablation]" >&2
    exit 2
fi
level=${2:-0}
case "$level" in [0-6]) ;; *) echo "Recursion level must be 0 through 6" >&2; exit 2 ;; esac
if (( level == 0 )); then default_threads=1; else default_threads=4; fi
threads=${FOLD_THREADS:-$default_threads}
if ! [[ $threads =~ ^[1-9][0-9]?$ ]] || (( threads > 64 )); then echo "FOLD_THREADS must be 1 through 64" >&2; exit 2; fi
here=$(cd -- "$(dirname -- "$0")" && pwd)
mkdir -- "$1"
result=$(cd -- "$1" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/sparkpq-packed-two.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
jobs=${BUILD_JOBS:-2}
native_pin=df4f670738000db55d24d949bcb6371dedebcb04
packed_pin=8c5885de51ee6616772f61934f8b07ee5652a56e
regression_pin=6232a9d72529d7263360b24cd28fa3cd1119f577
bloom_pin=dc348a1d8eacd739b6afbba37bd535acd6138988aba8d5c23d03d01aaa0073d5
oqs_pin=97f6b86b1b6d109cfd43cf276ae39c2e776aed80
spark_url=https://github.com/insomp/libsparkpq.git

checkout_pin() {
    local name=$1 pin=$2 url=$3
    git init -q "$work/$name"
    git -C "$work/$name" fetch --quiet --depth 1 "$url" "$pin"
    git -C "$work/$name" checkout --quiet --detach FETCH_HEAD
    test "$(git -C "$work/$name" rev-parse HEAD)" = "$pin"
}
checkout_pin native "$native_pin" "${SPARKPQ_NATIVE_URL:-$spark_url}"
checkout_pin packed "$packed_pin" "${SPARKPQ_PACKED_URL:-$spark_url}"

git clone --quiet "${BLOOM_SOURCE_URL:-https://github.com/reubenyap/bloom-lrs.git}" "$work/bloom"
checker="$work/native/experiments/native_bloom/prepare.py"
if git -C "$work/bloom" cat-file -e "$bloom_pin^{commit}" 2>/dev/null; then
    git -C "$work/bloom" checkout --quiet --detach "$bloom_pin"
elif ! python3 "$checker" "$work/bloom" --check >/dev/null 2>&1; then
    # SHA-1 mirrors can expose distinct IDs for the same SHA-256-pinned build inputs.
    while IFS= read -r revision; do
        git -C "$work/bloom" checkout --quiet --detach "$revision"
        if python3 "$checker" "$work/bloom" --check >/dev/null 2>&1; then break; fi
    done < <(git -C "$work/bloom" rev-list --all)
fi
for suite in native packed; do
    python3 "$work/$suite/experiments/native_bloom/prepare.py" "$work/bloom" --check
done

pin_file() {
    local path=$1 digest=$2
    printf '%s  %s\n' "$digest" "$path" | sha256sum --check
}
mkdir "$work/regression"
if [[ -n "${NATIVE_TWO_COIN_SOURCE:-}" ]]; then
    cp -- "$NATIVE_TWO_COIN_SOURCE" "$work/regression/two_notes.cpp"
else
    curl -fsSL "https://raw.githubusercontent.com/insomp/libsparkpq/$regression_pin/experiments/native_bloom/two_coin_offline/two_notes.cpp" -o "$work/regression/two_notes.cpp"
fi
pin_file "$work/regression/two_notes.cpp" d354db79bb9f2e954913d8653265a5367a9bbd6e70d721381e3b580215799542
archive=${LIBOQS_TARBALL:-$work/oqs.tar.gz}
if [[ -z "${LIBOQS_TARBALL:-}" ]]; then
    curl -fsSL "https://codeload.github.com/open-quantum-safe/liboqs/tar.gz/$oqs_pin" -o "$archive"
fi
pin_file "$archive" 9403aab4cb00b576dc3554cfdb92d386d66c10db28c310faed5d2968e1d4c538
tar -xzf "$archive" -C "$work"
cmake -S "$work/liboqs-$oqs_pin" -B "$work/oqs-build" -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON \
    -DOQS_MINIMAL_BUILD=KEM_ml_kem_768 -DOQS_USE_OPENSSL=OFF -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_PREFIX="$work/oqs"
cmake --build "$work/oqs-build" --parallel "$jobs"
cmake --install "$work/oqs-build"

common=(-DCMAKE_BUILD_TYPE=Release -DSPARKPQ_BUILD_NATIVE_BLOOM=ON -DSPARKPQ_BUILD_DURABLE_STATE=OFF "-DSPARKPQ_BLOOM_SOURCE_DIR=$work/bloom")
cmake -S "$work/native" -B "$work/native-build" "${common[@]}" \
    -DSPARKPQ_BUILD_PQ_WALLET=ON "-DSPARKPQ_OQS_ROOT=$work/oqs"
cmake --build "$work/native-build" --target sparkpq_bloom_wallet --parallel "$jobs"
cmake -S "$work/packed" -B "$work/packed-build" "${common[@]}" -DSPARKPQ_BUILD_PQ_WALLET=OFF
cmake --build "$work/packed-build" --target sparkpq_bloom_experiment --parallel "$jobs"

native_lib="$work/native-build/experiments/native_bloom"
packed_lib="$work/packed-build/experiments/native_bloom"
packed_src="$work/packed/experiments/native_bloom"
bash "$here/build_notes.sh" "$work/native" "$native_lib" "$work/oqs/lib/liboqs.a" "$work/regression" "$work/native_notes"
if [[ ${3:-} == --hint-ablation ]]; then
    bash "$here/size_bench/hint_ablation/run.sh" "$work" "$result" "$level" "$threads"
    exit 0
fi
if [[ ${3:-} == --size-bench ]]; then
    bash "$here/size_bench/run.sh" "$work" "$result" "$level" "$threads"
    exit 0
fi
cp -- "$packed_src/packed_module_bench.cpp" "$work/packed_bench_with_wallet.inc"
patch --batch --fuzz=0 "$work/packed_bench_with_wallet.inc" < "$here/wallet_fixture.patch"
"${CXX:-c++}" -std=c++20 -O3 -DNDEBUG -pthread -I"$here" -I"$work" -I"$packed_lib/generated/include" \
    -I"$packed_src" "$here/packed_two.cpp" "$packed_lib/libsparkpq_bloom_experiment.a" -o "$work/packed_two"

private="$work/receipts"
public="$result/fixture"
proofs="$result/proofs"
mkdir "$public" "$proofs"
"$work/native_notes" make "$private" | tee "$result/wallet.log"
"$work/packed_two" prove "$private" "$proofs" "$level" "$threads" | tee "$result/prove.log"
for name in chain.pub suite.pub matrix.bin funding.public native-funding-root.pub ring.bin out0.pub out1.pub; do
    cp -- "$private/$name" "$public/$name"
done
# Check wallet recovery from the two envelopes passed to the verifier.
"$work/native_notes" check "$private" "$public/out0.pub" "$public/out1.pub" | tee "$result/payees.log"
# Dispose of all wallet seeds, input positions and payer tapes before starting replay.
rm -rf -- "$private"
"$work/native_notes" public-check "$public" | tee "$result/funding.log"
"$work/packed_two" verify "$public" "$proofs" "$level" "$threads" | tee "$result/verify.log"
printf 'Public fixtures, signed proofs and aggregate results: %s\n' "$result"
