# Vendored mbedTLS

Upstream: https://github.com/Mbed-TLS/mbedtls
Version: mbedtls-3.6.8 (tag), source archive `mbedtls-3.6.8.tar.bz2`
SHA-256: `bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b`
License: Apache-2.0 OR GPL-2.0-or-later (see `LICENSE`; nova-tls itself uses
the Apache-2.0 branch)

Only `include/` and `library/` are vendored (public headers + all library
translation units, upstream defaults with
MBEDTLS_THREADING_C enabled). Preserve the config change, threading_alt.h
and the static Windows SRW callbacks in library/threading.c on every upgrade.
POSIX uses upstream pthreads. TLS 1.3 initializes shared PSA state during
handshakes. Both backends must work before the first concurrent call.

Nova also patches X.509 verification. Keep the OID entry in `library/oid.c`,
the borrowed DER view and flags in `include/mbedtls/x509{_crt,}.h`, the
parser and path check in `library/x509_crt.c` and `library/nova_name_constraints.h`.
The latter implements the IP/DNS subset of RFC 5280 sections 4.2.1.10 and
6.1, including locally trusted roots by explicit Nova policy. The budget
is 100,000 subtree visits per path. Unsupported constraints reject the
selected path even if noncritical. Changing the certificate layout requires
a new archive directory. Run `bash scripts/check-name-constraints.sh` against
the rebuilt Nova archive with OpenSSL 3 available for test certificates.

Dropped: `3rdparty/` (Everest/p256-m — both disabled in the
default config, not referenced by any compiled `.c`), `programs/`, `tests/`,
`doxygen/`, `scripts/`, `visualc/`, `cmake/`, `docs/`, `framework/` — none of
those are inputs to the plain-`cc` build this package uses (Plan 193 Ф.2
gate-3 "195-pattern": vendored C sources -> cc -> cache -> `[ffi] lib_dirs`,
mirrors the monorepo's `detect_or_build_libuv` precedent — no CMake, no
upstream build system).

Build: driven generically by `[ffi] vendor_src_dirs` in `nova.toml` — see
that file's comments and `compiler-codegen/src/test_runner.rs`
(`build_missing_vendor_ffi_libs`) in the main `nova` repo. First `nova test`
(or any build consuming this package's `[ffi]`) compiles every `.c` directly
under `library/` and archives the result into `native/lib/mbedtls-3.6.8-threaded-nc1/` under each name
declared in `[ffi] libs` (`mbedtls`, `mbedx509`, `mbedcrypto` — identical
combined archives; static-lib member extraction only pulls objects needed to
resolve outstanding externals, so duplicate content across the three
archives is harmless). Cached — rebuilt only if the archives are missing.

For upgrades, verify the official release archive against its published SHA-256.
Replace `include/`, `library/` and `LICENSE`, then reapply the three threading
changes above and the guard annotation in `library/debug_internal.h`.
Update the versioned library directory in `nova.toml`, the
regression script and both READMEs. The compiler reuses existing archives
without checking whether their sources or configuration changed.

Regression test after a clean Nova build on Linux, from the package root:

```sh
bash scripts/check-psa-parallel.sh
```
