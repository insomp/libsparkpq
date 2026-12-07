#!/bin/sh
set -eu
umask 077
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
src=$(CDPATH= cd -- "${1:?pinned libsparkpq checkout}" && pwd)
native=$(CDPATH= cd -- "${2:?native_bloom build directory}" && pwd)
oqs=${3:?liboqs static archive}
temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT
c++ -std=c++20 -O3 -Wall -Wextra -DNDEBUG -I"$src/experiments/native_bloom" -I"$native/generated/include" "$here/two_notes.cpp" "$native/libsparkpq_bloom_wallet.a" "$native/libsparkpq_bloom_experiment.a" "$oqs" -Wl,--wrap=RAND_priv_bytes -lcrypto -pthread -o "$temporary/two_notes"
"$temporary/two_notes" "$temporary" "${4:-with-change}"
