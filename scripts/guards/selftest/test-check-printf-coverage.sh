#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/../../.."
guard=scripts/guards/check-printf-coverage.sh
bash "$guard" .
work=$(mktemp -d)
trap 'rm -f "$work/scripts/psa_parallel.cpp"; rmdir "$work/scripts" "$work"' EXIT
mkdir "$work/scripts"
sed '/mbedtls_debug_snprintf/d' scripts/psa_parallel.cpp > "$work/scripts/psa_parallel.cpp"
if output=$(bash "$guard" "$work" 2>&1); then exit 1; fi
grep -Fq 'Missing format compatibility check for mbedtls_debug_snprintf' <<<"$output"
