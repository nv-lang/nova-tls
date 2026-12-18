/* SPDX-License-Identifier: Apache-2.0
 * Included by x509_crt.c after path construction. All views borrow the
 * certificate's immutable DER. No per-session state or additional ownership.
 */
#ifndef NOVA_NAME_CONSTRAINTS_H
#define NOVA_NAME_CONSTRAINTS_H

typedef struct {
    const unsigned char *p;
    size_t len;
} nova_nc_view;

enum { NC_DNS = 0x82, NC_IP = 0x87, NC_PERMIT = 0xa0, NC_EXCLUDE = 0xa1 };

/* Consume one definite, minimally encoded DER element. */
static int nova_nc_take(nova_nc_view *in, unsigned tag, nova_nc_view *out)
{
    if (in->len < 2 || in->p[0] != tag) return 0;
    size_t n = in->p[1], hdr = 2;
    if (n >= 128) {
        size_t bytes = n - 128;
        if (!bytes || bytes > sizeof(size_t) || bytes > in->len - 2 ||
            in->p[2] == 0) return 0;
        n = 0;
        while (bytes--) n = (n << 8) | in->p[hdr++];
        if (n < 128) return 0;
    }
    if (n > in->len - hdr) return 0;
    out->p = in->p + hdr;
    out->len = n;
    in->p += hdr + n;
    in->len -= hdr + n;
    return 1;
}

static int nova_nc_dns_valid(nova_nc_view name)
{
    size_t label = 0;
    if (!name.len || name.len > 253) return 0;
    for (size_t i = 0; i < name.len; ++i) {
        unsigned c = name.p[i];
        if (c == '.') {
            if (!label || name.p[i - 1] == '-') return 0;
            label = 0;
            continue;
        }
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || (c == '-' && label))) return 0;
        if (++label > 63) return 0;
    }
    return label && name.p[name.len - 1] != '-';
}

static int nova_nc_dns_match(nova_nc_view name, nova_nc_view base)
{
    /* A leading dot restricts the subtree to proper subdomains. */
    if (!base.len || (base.len == 1 && base.p[0] == '.')) return 1;
    if (name.len < base.len) return 0;
    size_t off = name.len - base.len;
    if (off && base.p[0] != '.' && name.p[off - 1] != '.') return 0;
    for (size_t i = 0; i < base.len; ++i) {
        /* Both operands are validated ASCII LDH labels. */
        if ((name.p[off + i] | 32) != (base.p[i] | 32)) return 0;
    }
    return 1;
}

static int nova_nc_ip_valid(nova_nc_view base)
{
    if (base.len != 8 && base.len != 32) return 0;
    unsigned zeros = 0;
    for (size_t i = base.len / 2; i < base.len; ++i) {
        for (unsigned bit = 128; bit; bit >>= 1) {
            if (!(base.p[i] & bit)) zeros = 1;
            else if (zeros) return 0;
        }
    }
    return 1;
}

static int nova_nc_ip_match(nova_nc_view name, nova_nc_view base)
{
    if (name.len * 2 != base.len) return 0;
    for (size_t i = 0; i < name.len; ++i) {
        if ((name.p[i] ^ base.p[i]) & base.p[i + name.len]) return 0;
    }
    return 1;
}

/* GeneralSubtrees is IMPLICIT. An explicit minimum, maximum, unsupported
 * GeneralName, empty group or unparsed suffix invalidates this path. */
static uint32_t nova_nc_group(nova_nc_view group, int excluded,
                              const mbedtls_x509_buf *san, size_t *budget,
                              int *has_dns)
{
    int constrained = 0, matched = 0;
    const uint32_t invalid = MBEDTLS_X509_BADCERT_UNSUPPORTED_CONSTRAINTS;
    if (!group.len) return invalid;
    while (group.len) {
        nova_nc_view tree, base;
        if (!*budget) return invalid;
        --*budget;
        if (!nova_nc_take(&group, 0x30, &tree) || !tree.len) return invalid;
        unsigned tag = tree.p[0];
        if (!nova_nc_take(&tree, tag, &base) || tree.len) return invalid;
        if (tag == NC_IP) {
            if (!nova_nc_ip_valid(base)) return invalid;
        } else if (tag == NC_DNS) {
            *has_dns = 1;
            nova_nc_view domain = base;
            if (domain.len && domain.p[0] == '.') {
                ++domain.p;
                --domain.len;
            }
            /* Empty and "." are accepted only as deny-all DNS exclusions. */
            if (domain.len ? !nova_nc_dns_valid(domain) : !excluded) return invalid;
        } else return invalid;
        if (san == NULL || (unsigned) san->tag != tag) continue;
        nova_nc_view name = { san->p, san->len };
        constrained = 1;
        if (tag == NC_IP) {
            if (name.len != 4 && name.len != 16) return invalid;
            matched |= nova_nc_ip_match(name, base);
        } else {
            /* Wildcards can intersect a narrower excluded subtree. Refuse
             * them under DNS constraints instead of treating '*' literally. */
            if (!nova_nc_dns_valid(name)) return invalid;
            matched |= nova_nc_dns_match(name, base);
        }
    }
    return constrained && (excluded ? matched : !matched)
           ? MBEDTLS_X509_BADCERT_NAME_CONSTRAINTS : 0;
}

static uint32_t nova_check_constraints(const mbedtls_x509_crt_verify_chain *path,
                                       const char *cn)
{
    const uint32_t invalid = MBEDTLS_X509_BADCERT_UNSUPPORTED_CONSTRAINTS;
    size_t budget = 100000;
    for (unsigned i = 0; i < path->len; ++i) {
        const mbedtls_x509_crt *ca = path->items[i].crt;
        if (!(ca->ext_types & MBEDTLS_X509_EXT_NAME_CONSTRAINTS)) continue;
        if (!i || !ca->ca_istrue) return invalid;
        nova_nc_view raw = { ca->name_constraints.p, ca->name_constraints.len };
        nova_nc_view seq;
        if (!nova_nc_take(&raw, 0x30, &seq) || raw.len || !seq.len) return invalid;
        for (unsigned tag = NC_PERMIT; tag <= NC_EXCLUDE; ++tag) {
            if (!seq.len || seq.p[0] != tag) continue;
            nova_nc_view group;
            int has_dns = 0;
            if (!nova_nc_take(&seq, tag, &group)) return invalid;
            /* Validate even if no subordinate presents the constrained type. */
            if (nova_nc_group(group, tag == NC_EXCLUDE, NULL, &budget, &has_dns))
                return invalid;
            for (unsigned j = 0; j < i; ++j) {
                const mbedtls_x509_crt *sub = path->items[j].crt;
                if (j && x509_name_cmp(&sub->subject, &sub->issuer) == 0) continue;
                /* Never let legacy CN fallback escape a DNS constraint. */
                if (!j && cn && has_dns &&
                    !(sub->ext_types & MBEDTLS_X509_EXT_SUBJECT_ALT_NAME))
                    return MBEDTLS_X509_BADCERT_NAME_CONSTRAINTS;
                for (const mbedtls_x509_sequence *s = &sub->subject_alt_names;
                     s && s->buf.p; s = s->next) {
                    if (s->buf.tag == (NC_DNS | 0x20) ||
                        s->buf.tag == (NC_IP | 0x20)) return invalid;
                    uint32_t result = nova_nc_group(group, tag == NC_EXCLUDE,
                                                    &s->buf, &budget, &has_dns);
                    if (result) return result;
                }
            }
        }
        if (seq.len) return invalid;
    }
    return 0;
}
#endif
