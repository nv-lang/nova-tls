**English** | [Русский](README.ru.md)

# nova-tls

TLS client/server for [Nova](https://nv-lang.org) — client + server handshake,
certificate-verification modes (system roots / custom CA / SPKI pinning —
chain and hostname verification is ALWAYS on; no insecure mode exists),
mutual TLS (mTLS), explicit proxy routing (`none` / `http` CONNECT tunnel /
`https` — refused rather than falling back to plaintext; NO ambient proxy or
credentials are ever read from the environment), startup trust binding
(`TrustBundle`: the root set is fingerprinted once, `sha256:<hex>` identity;
a changed root set is a NEW identity — `ClientConfig @trust_bundle` makes the
handshake refuse on mismatch instead of silently re-trusting), and
`io.Read`/`io.Write` conformance on top of `std.net.TcpStream`.

**Cost of a bound connect (system roots).** A config bound with
`@trust_bundle` compares the machine's current root set with the digest fixed
at startup on EVERY connect — that comparison is the binding. It reads the
store once per connect: the roots are loaded and parsed a single time, the
digest is taken from that loaded chain, and the same chain then verifies the
peer. Nothing is cached between connects, so a root store changed after
startup is still refused.

Dial through an explicit route with `dial_tls(host, port, config)` — it reads
the route from `config.proxy` (`ProxyMode.None` by default). `TlsStream.connect`
accepts an already connected `TcpStream` and does no routing of its own.
Closing: `close()` is graceful (close_notify → TCP close); scope cleanup is
always `@abort()` — a non-parking teardown WITHOUT a TLS alert (never parks in
I/O); call `close()` explicitly when the peer should see a clean TLS EOF.
The read side reports the peer's close_notify as a clean TLS EOF (empty read,
no error).

Backend: [mbedTLS](https://www.trustedfirmware.org/projects/mbed-tls/) via a
thin C shim (`native/tls_c_shim.c`) — pure C, no Rust/cargo required to build
this package. mbedTLS v3.6.8 is vendored at `native/mbedtls/` (Plan 193 Ф.2
gate-3, 2026-07-12 — see `native/mbedtls/VENDORED.md`) and self-builds on
first `nova test`/`nova build` via the generic `[ffi] vendor_src_dirs`
build-and-cache mechanism — no manual vcpkg/system install step required
(prebuilt archives must use this exact vendored configuration and mutex
backend because threading changes the layout of mbedTLS contexts).

Extracted from the Nova monorepo's `std/tls` (Plan 116 core design + Plan 195
mbedTLS backend swap) into a standalone repository per
[Plan 193](https://github.com/nv-lang/nova/blob/main/docs/plans/193-nova-tls-repo.md)
— the reference instance of Nova's native-module pattern
([Plan 195](https://github.com/nv-lang/nova/blob/main/docs/plans/195-native-modules-c-not-rust.md):
`.nv` facade + `.c` shim + prebuilt `.lib`, wired through `[ffi]`, zero Rust).
Public API is unchanged from `std.tls` — only the module path moved
(`std.tls.*` -> `tls.*`; see "Module path" note below).

## Upgrading to 0.5.0

Upgrade the compiler, standard library and runtime together to
`oracle-v0.1.20` before updating the `tls` dependency to `0.5.0`.
The minor release adopts the incompatible D524 attribute syntax. In your
own attributes, replace named arguments such as `#stable(since = "0.1")`
with `#stable(since: "0.1")`. For a method on a raw-pointer receiver, dereference it explicitly,
as in `shared.broken*.load()`.

## Usage

```nova
import tls.{TlsStream, ClientConfig, VerificationMode}
import std.net.{Net, TcpStream, SocketAddr, real_net}

fn fetch(host str, port u16) Net -> Result[(), TlsError] {
    ro tcp = TcpStream.connect(SocketAddr.new(host, port))!!
    ro cfg = ClientConfig.new(host)
    consume stream = TlsStream.connect(tcp, cfg)!!
    stream.write_all("GET / HTTP/1.1\r\nHost: ${host}\r\n\r\n".bytes())!!
    ro resp = stream.read_to_vec(4096)!!
    stream.close()
    Ok(())
}
```

## Server deadlines and duplex I/O

Pass the connected socket from `listener.accept()` to `TlsStream.accept(tcp, config)`.
Use `TlsStream.accept_until(tcp, config, deadline)` for an absolute `Monotonic`
deadline. The function owns the TCP stream and TLS session until the handshake
scope joins. It raises `Fail[TimeoutError]` on expiry and returns other failures
as `Err(TlsError)`, including the original transport error in `TlsError.Net`.

Use `consume (reader, writer) = stream.into_split()` after either handshake.
Transfer each half once with `spawn consume reader` and `spawn consume writer`.
The reader implements `read` and `read_bytes`. The writer implements `write`,
`write_all` and `flush`. A waiting reader permits concurrent writes.

- Closing the reader releases its share. The writer can keep sending.
- `writer.finish()` sends `close_notify`, reports TLS and write errors and
  releases the writer. `writer.close()` performs the same operation best effort.
  The reader can still receive a reply. Apply a deadline when flushing may stall.
- Writer abort and scope cleanup skip the TLS alert. The last half releases
  the native session and TCP socket. Cancelling an in-flight socket wait can
  abort the shared transport. Terminate both halves on that error.

See [the loopback tests](src/duplex_test.nv) for both closing orders and cancellation.

## Write idle bound

`TlsStream.write_all_idle(data, idle Duration) Net Time Fail[TimeoutError] -> Result[(), TlsError]`
writes one finished buffer and gives every ciphertext piece a budget of `idle`.
The budget starts right before the piece's socket write; only a socket write
that reports completion starts the budget of the next piece. Encryption and
waiting for the caller's next buffer are not part of the bound, so pass a
buffer per call instead of holding the stream across producer pauses. The
ordinary `write`, `write_all` and `flush` are unchanged.

- The bound proves progress of the local socket write, not delivery to the peer.
- Expiry raises `Fail[TimeoutError]`. An external cancellation keeps its own
  route, as for any `Net` call; it is never reported as the deadline.
- A piece that did not report completion is never written again. From that
  moment the stream is broken: `write`, `write_all`, `flush`, `read` and
  `read_bytes` return `TlsError.Internal`, `close()` sends no `close_notify`
  and flushes nothing, `abort()` releases it. `into_split` drops the queued
  ciphertext and both halves refuse the same way.
- The peer sees a socket end without `close_notify`, that is a truncated
  connection on its side.

See [the loopback tests](src/write_idle_test.nv) for a progressing slow write,
a silent peer, an external cancellation and the split after a refusal.

### Writing after a split in 0.3.5

After `into_split()`, call `writer.write_all_idle(data, idle)` on the
`TlsWriteHalf`. It has the same signature and per-piece budget as
`TlsStream.write_all_idle`. Waiting for the output lock and encrypting
are outside the budget. The reader can decrypt incoming data while the
socket write is pending. If it needs to send a TLS protocol record,
it waits for the output lock.

On timeout, cancellation or write failure, have the respective owners
call `writer.abort()` and `reader.close()`. Do not retry the data.
After an interrupted transmission, `finish()` returns an error without
sending `close_notify`. Cancellation may close the shared socket.

In 0.3.5, `#unstable` covers `TlsStream.accept_until`, `TlsStream.into_split`,
both half types and their methods, and both implementations of
`write_all_idle`. Their APIs may change.

### Changes and boundaries in 0.3.3

- Added `TlsStream.accept_until`, `TlsStream.into_split`, `TlsReadHalf` and
  `TlsWriteHalf` (section above). Nothing already published in 0.3.2 changed
  its signature or behaviour; `TlsStream.accept` keeps its `#stable(since = "0.1")`
  contract.
- The split writer reports the transport's own error after a cancelled socket
  read. Which variant that is belongs to the Nova runtime, not to this package:
  Oracle 0.1.16 reports `NetError.Cancelled`, Oracle 0.1.17 reports
  `NetError.Closed`. `duplex_test.nv` pins the expectation to a raw `TcpStream`
  control run in the same process.
- Requires a Nova compiler that has `std.time.duration.Monotonic` and
  `supervised(deadline:)`; verified on Oracle 0.1.17 (Windows x86_64) with the
  62 local tests plus the negative fixture. The live test
  `stream_leak_live_test_slow.nv` (M-187) is part of the slow lane only and was
  not run for this release.

## Which roots `SystemRoots` trusts (0.2.0)

`VerificationMode.SystemRoots`, the default, loads the machine's trust anchors
from the first source that yields at least one root, and uses that source whole
(sources are never merged, or a root the owner removed from the OS store would
come back through the embedded list):

1. **the OS store**: on Windows, the `ROOT` system store (crypt32);
2. **a system bundle**: the first readable PEM file among
   `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
   `/etc/ssl/ca-bundle.pem`, `/etc/pki/tls/cacert.pem`,
   `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, `/etc/ssl/cert.pem`;
3. **the embedded Mozilla list** (`native/tls_mozilla_roots.h`), always present.

`tls.system_roots()` runs the same loader and reports what it found:
`SystemRootsInfo { source, detail, count }`, where `detail` names the store or the
bundle path. Log it at startup; it is the first thing to look at when a handshake
fails with `CertificateInvalid`.

**What changed from 0.1.x.** Up to 0.1.8 `SystemRoots` meant the embedded list
only. A root the machine's owner trusts on purpose (a corporate CA, or a security
product that inspects TLS and installs its own root into the OS store) was
therefore refused, while the OS and every browser on the machine accepted it.
To keep the old behaviour, pass the embedded list explicitly as `CustomRoots`.

**Known limit on Windows.** The `ROOT` store holds the roots fetched so far.
Windows downloads more lazily, when its own verifier meets them. A site chained to
a root that no program on the machine has needed yet can fail here, although a
browser would pass.

macOS has no OS-store step (its keychain needs the Security framework); it reads
`/etc/ssl/cert.pem`.

## X.509 name constraints

Nova applies IP and DNS `nameConstraints` from the selected trust anchor and
each intermediate CA, whether critical or noncritical. Every relevant SAN
on a subordinate certificate must pass, including names other than the
connection target. Self-issued intermediates are exempt from checks on their
own names. Their constraints still apply below them. A permitted IP range
alone does not restrict DNS identities. To forbid DNS SANs, explicitly
exclude DNS (the local profile treats an empty DNS exclusion or `.` as all DNS).

IPv4 and IPv6 use contiguous masks. DNS uses ASCII labels, case-insensitive
suffixes on label boundaries, and a leading dot for subdomains only. Under
DNS constraints, wildcard SANs and legacy CN fallback are rejected.
Unsupported constraint types (including URI, email and directoryName),
malformed subtrees and excessive evaluation work fail closed on that path.
Violations surface as `CertificateInvalid` during verification. Successfully
loading a root bundle alone does not establish that a path will be accepted.

## Layout

```
nova-tls/
├── nova.toml            [package] name = "tls"; [lib] src = "src"; [ffi] native shim
├── native/
│   ├── tls_c_shim.c      mbedTLS backend (compiled via [ffi] c_shims)
│   ├── tls_shim.h         C-side prototypes (Nova <-> C ABI contract)
│   └── tls_mozilla_roots.h  compiled-in Mozilla root CA bundle
└── src/
    ├── ffi.nv             extern "C" fn declarations against native/tls_c_shim.c
    ├── error.nv            TlsError (typed error surface)
    ├── config.nv           ClientConfig / ServerConfig / VerificationMode / ClientCertMode
    ├── roots.nv            system_roots(): where SystemRoots takes its trust anchors
    ├── client.nv           TlsStream.connect (client handshake)
    ├── server.nv           TlsStream.accept / accept_until (server handshake)
    ├── duplex.nv           TlsReadHalf / TlsWriteHalf
    ├── stream.nv           TlsStream (sans-I/O pump + io.Read/io.Write conformance)
    ├── *_test.nv           peer tests (same-module, positive)
    ├── neg/                EXPECT_COMPILE_ERROR fixtures (standalone CUs)
    └── testdata/           self-signed fixture certs (server + mTLS client CA/leaf)
```

## Module path

D78 rev-4 (root peers, `spec/decisions/07-modules.md` "Root peers —
`.nv`-файлы прямо в source root") lets `.nv` files that sit directly in
the package's source root (`src/`, per `[lib] src` above) declare the
single-segment `module <package_name>` form — a peer group analogous to
Cargo's `lib.rs`. This package's whole surface lives directly in `src/`
(`src/{client,server,stream,...}.nv`, all declaring `module tls`), so the
resulting module is the bare package name, `tls` — no statter. Import as
`import tls.{TlsStream, ...}`, both from another package's `[dependencies]`
consumer and from an independent same-package file (e.g. `src/neg/*.nv`
uses `import tls.{ClientConfig}` to reach these peers).

Before the rev-4 amendment this package used to live at `src/tls/*.nv`
under the older rev-3 `parent_dir.target` rule, which forced the domain
folder to repeat the package name (`module tls.tls`, import
`tls.tls.{...}`) — migrated to root peers 2026-07-13 (Plan 202 Ф.3).

## Building standalone

Requires the Nova toolchain (`nova` CLI + clang). No Rust/cargo, no manual
mbedTLS install — mbedTLS self-builds from the vendored source at
`native/mbedtls/` on first run (Plan 193 Ф.2 gate-3). The threaded build uses
`native/lib/mbedtls-3.6.8-threaded-nc1/`. Never copy old archives into this directory.

```sh
# Boehm GC (mandatory Nova runtime dep) needs its own lib/include dirs —
# point NOVA_GC_LIB_DIR (+ optional NOVA_GC_INCLUDE_DIR) at a prebuilt
# bdwgc if it isn't reachable via the default vcpkg/system lookup
# (see compiler-codegen/src/test_runner.rs detect_boehm).
#
# `nova` does not (yet) bundle/locate the standard library relative to the
# nova.exe install — a standalone package must point it at a Nova checkout's
# std/ via NOVA_STD_PATH (compiler-codegen/src/manifest.rs resolve_std_path):
export NOVA_STD_PATH=/path/to/nova/std

# Ditto for the compiler's own C runtime (compiler-codegen/nova_rt/ + the
# libuv submodule it needs) — NOVA_CG_INCLUDE / NOVA_RT_DIR, symmetric with
# NOVA_STD_PATH above (resolve_paths in nova-cli/src/main.rs; this is what
# closed the Plan 193 Ф.1 blocker previously documented here — no more need
# to vendor the compiler's runtime into this repo):
export NOVA_CG_INCLUDE=/path/to/nova/compiler-codegen
export NOVA_RT_DIR=/path/to/nova/compiler-codegen/nova_rt

# Use `nova test`, not `nova build <single-file>`, for anything beyond a
# syntax/import smoke check — this package has no `main`, and isolated
# single-file builds of a library CU can hit generic-inference ambiguities
# that a full test CU resolves via its own call sites (verified upstream:
# the same `ffi.nv` hits it identically inside the Nova monorepo).
nova test src
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at
your option — same terms as the Nova compiler and standard library.
