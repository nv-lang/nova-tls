/* Native, memory-only wire TLS regression; existing local fixture CA/key only.
 * run_native_tests.py instruments BOTH shim and every vendored mbedTLS TU.
 * Each independent lifecycle ends with zero blocks/bytes after PSA shutdown. */
#define NOVA_USE_MBEDTLS 1
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <psa/crypto.h>
#include <psa/crypto_extra.h>
static size_t live_blocks, live_bytes;
typedef union { max_align_t align; size_t bytes; } Allocation;
void *tracked_malloc(size_t n) {
    Allocation *p = malloc(sizeof(*p) + n);
    assert(p); p->bytes = n; live_blocks++; live_bytes += n; return p + 1;
}
void tracked_free(void *ptr) {
    if (!ptr) return;
    Allocation *p = (Allocation *)ptr - 1;
    assert(live_blocks && live_bytes >= p->bytes);
    live_blocks--; live_bytes -= p->bytes; free(p);
}
void *tracked_calloc(size_t n, size_t size) {
    void *p = tracked_malloc(n * size); memset(p, 0, n * size); return p;
}
void *tracked_realloc(void *ptr, size_t n) {
    if (!ptr) return tracked_malloc(n);
    Allocation *old = (Allocation *)ptr - 1;
    size_t old_bytes = old->bytes;
    Allocation *p = realloc(old, sizeof(*p) + n);
    assert(p); p->bytes = n; live_bytes = live_bytes - old_bytes + n; return p + 1;
}
#define malloc tracked_malloc
#define calloc tracked_calloc
#define realloc tracked_realloc
#define free tracked_free
#include "../../native/tls_c_shim.c"
#undef malloc
#undef calloc
#undef realloc
#undef free

static const unsigned char pin[32] = {
    0x92,0xf7,0x09,0x93,0x97,0xe8,0xc4,0x80,0x7a,0x31,0x10,0x0b,0xf3,0xb7,0xb7,0x94,
    0x01,0x17,0x0a,0x13,0x85,0x1c,0x92,0xc9,0xfe,0xd5,0x9d,0xe4,0x92,0xcf,0x2c,0x34
};
static unsigned char *load_fixture(const char *dir, const char *file, size_t *len) {
    char path[1024]; snprintf(path, sizeof(path), "%s/%s", dir, file);
    FILE *f = fopen(path, "rb"); assert(f);
    assert(fseek(f, 0, SEEK_END) == 0); long n = ftell(f); assert(n > 0); rewind(f);
    unsigned char *p = malloc((size_t)n + 1); assert(p);
    assert(fread(p, 1, (size_t)n, f) == (size_t)n); fclose(f);
    p[n] = 0; *len = (size_t)n; return p;
}
typedef struct { NovaTlsSession *server; int seen; } SniHost;
static int require_sni(void *ctx, mbedtls_ssl_context *ssl,
                        const unsigned char *name, size_t len) {
    SniHost *host = ctx;
    host->seen++;
    if (len != 9 || memcmp(name, "localhost", 9)) return -1;
    return mbedtls_ssl_set_hs_own_cert(ssl, &host->server->own_cert, &host->server->own_key);
}
static int transfer(intptr_t source, intptr_t destination) {
    unsigned char buf[65536];
    while (tls_pending_out_len(source) > 0) {
        intptr_t n = tls_write_tls(source, buf, sizeof(buf)); assert(n > 0);
        assert(tls_read_tls(destination, buf, n) == n);
        intptr_t rc = tls_process(destination); if (rc < 0) return (int)rc;
    }
    return 0;
}
static void handshake_policy(int pinned /* 0 = PKI/PEM roots, 1 = SPKI pin */,
                              const unsigned char *cert, size_t cert_len,
                              const unsigned char *key, size_t key_len) {
    intptr_t err = 0;
    intptr_t sc = tls_server_cfg_new();
    assert(tls_cfg_cert_key_pem(sc, cert, cert_len, key, key_len) == 0);
    intptr_t server = tls_server_new(sc, &err); assert(server);
    SniHost host = { (NovaTlsSession *)server, 0 };
    mbedtls_ssl_conf_sni(&host.server->conf, require_sni, &host);
    intptr_t cc = tls_client_cfg_new();
    /* No insecure mode exists (0.33 «сервис»): only PKI roots or SPKI pins. */
    if (pinned) assert(tls_cfg_verify_pinned(cc, pin, 1) == 0);
    else assert(tls_cfg_verify_pem(cc, cert, cert_len) == 0);
    intptr_t client = tls_client_new(cc, (const unsigned char *)"localhost", 9, &err);
    assert(client);
    for (int step = 0; step < 100 && (tls_is_handshaking(client) || tls_is_handshaking(server)); step++) {
        assert(transfer(client, server) == 0);
        assert(transfer(server, client) == 0);
    }
    assert(host.seen == 1); /* actual wire SNI in both pin and PKI modes */
    assert(!tls_is_handshaking(client) && !tls_is_handshaking(server));
    if (pinned) {
        /* The pin-flags probe is meaningful only for the pinned client: a
         * PKI-mode client carries no pins at all. */
        NovaTlsSession *c = (NovaTlsSession *)client;
        uint32_t required = MBEDTLS_X509_BADCERT_CN_MISMATCH | MBEDTLS_X509_BADCERT_EXPIRED |
                            MBEDTLS_X509_BADCERT_FUTURE | MBEDTLS_X509_BADCERT_BAD_KEY;
        uint32_t flags = required | MBEDTLS_X509_BADCERT_NOT_TRUSTED;
        assert(_tls_verify_pinned_cb(c, &host.server->own_cert, 0, &flags) == 0);
        assert(flags == required); /* pin clears CA trust ONLY */
    }
    tls_send_close_notify(client);
    assert(transfer(client, server) == 0);
    tls_free(client); tls_free(server);
    // Independent test lifecycle: all sessions are now gone. TLS 1.3 owns
    // process-wide PSA RNG/key-slot allocations, retired ONLY by this test.
    // Production tls_free must never tear down globals used by other sessions.
    mbedtls_psa_crypto_free();
    assert(live_blocks == 0 && live_bytes == 0);
}
/* A bound connect loads the system roots once: the digest comes from the loaded
 * chain and the builder hands that chain to the session. Every owner of the
 * snapshot must release it, on each of its four exits. */
static void assert_nothing_live(void) {
    mbedtls_psa_crypto_free();
    assert(live_blocks == 0 && live_bytes == 0);
}
static void snapshot_lifecycle(void) {
    unsigned char a[32], b[32];
    intptr_t err = 0, source = 0;
    /* 1. Released by its caller. */
    intptr_t rs = tls_roots_snapshot_new(); assert(rs);
    assert(tls_roots_snapshot_digest(rs, a) > 0);
    assert(tls_system_roots_fingerprint(b, &source) == 0);
    assert(memcmp(a, b, 32) == 0); /* the one-shot form digests the same loader's chain */
    tls_roots_snapshot_free(rs);
    assert_nothing_live();
    /* 2. Released by a builder that never became a session. */
    intptr_t cc = tls_client_cfg_new();
    assert(tls_cfg_verify_snapshot(cc, tls_roots_snapshot_new()) == 0);
    tls_cfg_free(cc);
    assert_nothing_live();
    /* 3. Moved into a session. */
    cc = tls_client_cfg_new();
    assert(tls_cfg_verify_snapshot(cc, tls_roots_snapshot_new()) == 0);
    intptr_t client = tls_client_new(cc, (const unsigned char *)"example.com", 11, &err);
    assert(client);
    tls_free(client);
    assert_nothing_live();
    /* 4. Consumed by a tls_client_new that fails before the move. */
    cc = tls_client_cfg_new();
    assert(tls_cfg_verify_snapshot(cc, tls_roots_snapshot_new()) == 0);
    assert(tls_client_new(cc, (const unsigned char *)"bad name!", 9, &err) == 0);
    assert(err == TLS_ERR_INVALID_SNI);
    assert_nothing_live();
    /* 5. A snapshot without roots is refused and still released. */
    cc = tls_client_cfg_new();
    assert(tls_cfg_verify_snapshot(cc, 0) == TLS_ERR_BADARG);
    tls_cfg_free(cc);
    assert_nothing_live();
}
int main(int argc, char **argv) {
    assert(argc == 2);
    snapshot_lifecycle();
    size_t cert_len, key_len;
    unsigned char *cert = load_fixture(argv[1], "localhost_cert.pem", &cert_len);
    unsigned char *key = load_fixture(argv[1], "localhost_key.pem", &key_len);
    for (int i = 0; i < 500; i++) {
        handshake_policy(0, cert, cert_len, key, key_len);
        handshake_policy(1, cert, cert_len, key, key_len);
    }
    free(cert); free(key);
    mbedtls_psa_crypto_free();
    assert(live_blocks == 0 && live_bytes == 0);
    puts("PASS: 1000 wire-SNI handshakes (pin, PKI); pin flags preserved; zero native allocations");
    return 0;
}
