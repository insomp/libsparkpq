#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd)
case "${1:-with-change}" in with-change|single-output) mode=${1:-with-change} ;; *) echo 'usage: build_and_run.sh [with-change|single-output]' >&2; exit 2 ;; esac
work=$(mktemp -d "${TMPDIR:-/tmp}/two-note-build.XXXXXXXX")
printf 'Build directory: %s\n' "$work"

spark_pin=df4f670738000db55d24d949bcb6371dedebcb04
bloom_pin=dc348a1d8eacd739b6afbba37bd535acd6138988aba8d5c23d03d01aaa0073d5
oqs_pin=97f6b86b1b6d109cfd43cf276ae39c2e776aed80
oqs_sha=9403aab4cb00b576dc3554cfdb92d386d66c10db28c310faed5d2968e1d4c538
spark_url=${SPARKPQ_SOURCE_URL:-https://github.com/insomp/libsparkpq.git}
bloom_url=${BLOOM_SOURCE_URL:-https://github.com/reubenyap/bloom-lrs.git}
jobs=${BUILD_JOBS:-2}

git init -q "$work/libsparkpq"
git -C "$work/libsparkpq" fetch --depth 1 "$spark_url" "$spark_pin"
git -C "$work/libsparkpq" checkout --quiet --detach FETCH_HEAD
test "$(git -C "$work/libsparkpq" rev-parse HEAD)" = "$spark_pin"

git clone --quiet "$bloom_url" "$work/bloom"
checker="$work/libsparkpq/experiments/native_bloom/prepare.py"
if git -C "$work/bloom" cat-file -e "$bloom_pin^{commit}" 2>/dev/null; then
    git -C "$work/bloom" checkout --quiet --detach "$bloom_pin"
elif ! python3 "$checker" "$work/bloom" --check >/dev/null 2>&1; then
    # SHA-1 mirrors can expose different object IDs. The pinned Spark checker
    # authenticates every build input by its reviewed SHA-256 digest.
    while IFS= read -r rev; do
        git -C "$work/bloom" checkout --quiet --detach "$rev"
        if python3 "$checker" "$work/bloom" --check >/dev/null 2>&1; then break; fi
    done < <(git -C "$work/bloom" rev-list --all)
fi
python3 "$checker" "$work/bloom" --check

archive=${LIBOQS_TARBALL:-$work/liboqs.tar.gz}
if [[ -z "${LIBOQS_TARBALL:-}" ]]; then
    curl --fail --location --silent --show-error \
        "https://codeload.github.com/open-quantum-safe/liboqs/tar.gz/$oqs_pin" -o "$archive"
fi
printf '%s  %s\n' "$oqs_sha" "$archive" | sha256sum --check
tar -xzf "$archive" -C "$work"
cmake -S "$work/liboqs-$oqs_pin" -B "$work/oqs-build" \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_DIST_BUILD=ON -DOQS_MINIMAL_BUILD=KEM_ml_kem_768 -DOQS_USE_OPENSSL=OFF \
    -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_PREFIX="$work/oqs-install"
cmake --build "$work/oqs-build" --parallel "$jobs"
cmake --install "$work/oqs-build"

cmake -S "$work/libsparkpq" -B "$work/native" -DCMAKE_BUILD_TYPE=Release \
    -DSPARKPQ_BUILD_NATIVE_BLOOM=ON -DSPARKPQ_BUILD_DURABLE_STATE=OFF \
    -DSPARKPQ_BUILD_PQ_WALLET=ON -DSPARKPQ_BLOOM_SOURCE_DIR="$work/bloom" \
    -DSPARKPQ_OQS_ROOT="$work/oqs-install"
cmake --build "$work/native" --target sparkpq_bloom_wallet --parallel "$jobs"
bash "$here/run.sh" "$work/libsparkpq" "$work/native/experiments/native_bloom" \
    "$work/oqs-install/lib/liboqs.a" "$mode"
