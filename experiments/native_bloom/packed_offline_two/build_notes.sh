#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 5 ]]; then
    echo 'usage: build_notes.sh NATIVE_LIBSPARKPQ NATIVE_BUILD_EXPERIMENT_DIR STATIC_LIBOQS TWO_COIN_REGRESSION_DIR OUTPUT_BINARY' >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
"${CXX:-c++}" -std=c++20 -O3 -Wall -Wextra -DNDEBUG \
    -I"$1/experiments/native_bloom" -I"$2/generated/include" -I"$4" "$here/native_notes.cpp" \
    "$2/libsparkpq_bloom_wallet.a" "$2/libsparkpq_bloom_experiment.a" "$3" \
    -Wl,--wrap=RAND_priv_bytes -lcrypto -pthread -o "$5"
