/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Drive the real Nova TLS handshake in memory with a fresh client per case. */
#include "tls_shim.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t read_pem(const char *path, uint8_t *out)
{
    FILE *file = fopen(path, "rb");
    assert(file);
    size_t n = fread(out, 1, 16384, file);
    assert(n && feof(file) && !ferror(file));
    fclose(file);
    return n;
}

static int step(intptr_t from, intptr_t to)
{
    uint8_t buf[32768];
    intptr_t rc = tls_process(from);
    if (rc < 0) return (int)rc;
    while ((rc = tls_write_tls(from, buf, sizeof(buf))) > 0) {
        assert(tls_read_tls(to, buf, rc) >= 0);
    }
    assert(rc == 0);
    return 0;
}

int main(int argc, char **argv)
{
    assert(argc == 5 || argc == 7);
    int mtls = argc == 7;
    uint8_t roots[16384], cert[16384], key[16384], msg[256] = {0};
    size_t n = read_pem(argv[1], roots), l = read_pem(argv[2], cert);
    size_t k = read_pem("leaf.key", key);
    intptr_t err = 0, cfg = tls_client_cfg_new();
    assert(cfg && tls_cfg_verify_pem(cfg, roots, n) == 0);
    if (mtls && strcmp(argv[6], "absent")) {
        uint8_t identity[16384];
        size_t ilen = read_pem(argv[6], identity);
        assert(tls_cfg_cert_key_pem(cfg, identity, ilen, key, k) == 0);
    }
    intptr_t client = tls_client_new(cfg, (const uint8_t *)argv[3], strlen(argv[3]), &err);
    assert(client && !err);
    cfg = tls_server_cfg_new();
    assert(cfg && tls_cfg_cert_key_pem(cfg, cert, l, key, k) == 0);
    if (mtls) {
        assert(tls_cfg_client_auth_pem(cfg, roots, n, !strcmp(argv[5], "required")) == 0);
    }
    intptr_t server = tls_server_new(cfg, &err);
    assert(server && !err);
    int rc = 0, done = 0;
    for (int i = 0; i < 50; ++i) {
        rc = step(client, server);
        if (rc < 0) break;
        rc = step(server, client);
        if (rc < 0) {
            assert(mtls);
            break;
        }
        if (!tls_is_handshaking(client) && !tls_is_handshaking(server)) {
            done = 1;
            break;
        }
    }
    tls_last_error(mtls ? server : client, msg, sizeof(msg) - 1);
    const char *actual = done ? "ok" : rc == -5 ? "hostname" :
        rc != -3 ? "unexpected" :
        strstr((char *)msg, "unsupported or malformed") ? "unsupported" :
        strstr((char *)msg, "name constraints violation") ? "denied" : "untrusted";
    printf("%s %s %s: %s (expected %s) %s\n", argv[1], argv[2], argv[3], actual, argv[4], msg);
    tls_free(client);
    tls_free(server);
    return strcmp(actual, argv[4]) != 0;
}
