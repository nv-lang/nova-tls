#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -f -- "$work/psa_parallel"; rmdir -- "$work"' EXIT
"${CXX:-c++}" -std=c++11 -pthread -Inative/mbedtls/include scripts/psa_parallel.cpp \
    native/lib/mbedtls-3.6.8-threaded-nc1/libmbedcrypto.a -o "$work/psa_parallel"
for i in {1..100}; do
    timeout -k 2 10 "$work/psa_parallel" || {
        echo "Concurrent PSA first use failed on run $i" >&2
        exit 1
    }
done
echo "Concurrent PSA first use passed in 100 fresh processes"
