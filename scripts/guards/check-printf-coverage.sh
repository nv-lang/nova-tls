#!/usr/bin/env bash
set -eu
cd "${1:-.}"
for symbol in std::snprintf mbedtls_snprintf mbedtls_debug_snprintf; do
    grep -Fq " $symbol(" scripts/psa_parallel.cpp || {
        echo "Missing format compatibility check for $symbol" >&2
        exit 1
    }
done
grep -Fq 'scripts/psa_parallel.cpp' scripts/check-psa-parallel.sh
grep -Fq 'run: bash scripts/check-psa-parallel.sh' .github/workflows/pkg-gate.yml
