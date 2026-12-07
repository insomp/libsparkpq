#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "${1:?pinned libsparkpq checkout}" && pwd)
native=$(cd "${2:?native_bloom build directory}" && pwd)
oqs=${3:?liboqs archive path}
c++ -std=c++20 -O3 -DNDEBUG -I"$src/experiments/native_bloom" -I"$native/generated/include" \
    "$here/roles_v2.cpp" "$native/libsparkpq_bloom_wallet.a" "$native/libsparkpq_bloom_experiment.a" \
    "$oqs" -lcrypto -pthread -o "$here/roles_v2"
"$here/roles_v2"
