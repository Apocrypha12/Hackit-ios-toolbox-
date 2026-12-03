#include "trust/patch.h"
#include "util/config.h"
#include "util/log.h"

#include <plist/plist.h>
#include <openssl/evp.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_OPS 4096
#define GEN_MAX_RUN 32
#define GEN_CONTEXT 8

const char *patch_dir(void) { return config_get("patch.dir", "./patches"); }

int patch_sha256_file(const char *path, char out[65])
{
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_DigestInit_ex(c, EVP_sha256(), NULL);
    uint8_t buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) EVP_DigestUpdate(c, buf, n);
    fclose(f);
    uint8_t md[32];
    unsigned int len = 0;
    EVP_DigestFinal_ex(c, md, &len);
    EVP_MD_CTX_free(c);
    for (unsigned i = 0; i < len; i++) sprintf(out + i * 2, "%02x", md[i]);
    out[len * 2] = 0;
    return 0;
}

static int hexbuf(const char *hex, uint8_t **out, size_t *len)
{
    size_t hl = strlen(hex);
    if (hl % 2) return -1;
    *len = hl / 2;
    *out = malloc(*len ? *len : 1);
    if (!*out) return -1;
    for (size_t i = 0; i < *len; i++) {
        unsigned v;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) { free(*out); return -1; }
        (*out)[i] = (uint8_t)v;
    }
    return 0;
}

static char *str_item(plist_t d, const char *k)
{
    plist_t v = plist_dict_get_item(d, k);
    if (!v || plist_get_node_type(v) != PLIST_STRING) return NULL;
    char *s = NULL;
    plist_get_string_val(v, &s);
    return s;
}

int patch_load(const char *build, struct patch_set *out)
{
    memset(out, 0, sizeof(*out));
    char path[256];
    snprintf(path, sizeof(path), "%s/%s.plist", patch_dir(), build);
    snprintf(out->source, sizeof(out->source), "%s", path);

    FILE *f = fopen(path, "rb");
    if (!f) { log_error("no patch table for build %s (%s)", build, path); return -1; }
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    char *raw = malloc((size_t)sz);
    if (!raw || fread(raw, 1, (size_t)sz, f) != (size_t)sz) { free(raw); fclose(f); return -1; }
    fclose(f);

    plist_t root = NULL;
    if (plist_from_memory(raw, (uint32_t)sz, &root, NULL) != PLIST_ERR_SUCCESS) {
        log_error("%s is not a valid plist", path);
        free(raw);
        return -1;
    }
    free(raw);

    char *b = str_item(root, "Build"); if (b) { snprintf(out->build, sizeof(out->build), "%s", b); free(b); }
    char *p = str_item(root, "Product"); if (p) { snprintf(out->product, sizeof(out->product), "%s", p); free(p); }
    char *h = str_item(root, "SHA256"); if (h) { snprintf(out->sha256, sizeof(out->sha256), "%s", h); free(h); }
    char *d = str_item(root, "Description"); if (d) { snprintf(out->description, sizeof(out->description), "%s", d); free(d); }

    if (!out->build[0] || strcmp(out->build, build) != 0) {
        log_error("patch table build '%s' != requested '%s'", out->build, build);
        plist_free(root);
        return -1;
    }

    plist_t ops = plist_dict_get_item(root, "Patches");
    uint32_t n = ops ? plist_array_get_size(ops) : 0;
    if (n == 0 || n > MAX_OPS) { log_error("patch table has %u ops", n); plist_free(root); return -1; }

    out->ops = calloc(n, sizeof(*out->ops));
    for (uint32_t i = 0; i < n; i++) {
        plist_t e = plist_array_get_item(ops, i);
        plist_t off = plist_dict_get_item(e, "Offset");
        char *ex = str_item(e, "Expect");
        char *rp = str_item(e, "Replace");
        if (!off || !ex || !rp) {
            log_error("op %u malformed", i);
            free(ex); free(rp);
            plist_free(root);
            patch_set_free(out);
            return -1;
        }
        uint64_t o = 0;
        plist_get_uint_val(off, &o);
        out->ops[i].offset = (size_t)o;
        hexbuf(ex, &out->ops[i].expect, &out->ops[i].expect_len);
        hexbuf(rp, &out->ops[i].replace, &out->ops[i].replace_len);
        if (out->ops[i].expect_len == 0) {
            log_error("op %u has empty Expect — verification would be a no-op", i);
            free(ex); free(rp);
            plist_free(root);
            patch_set_free(out);
            return -1;
        }
        out->n_ops++;
        free(ex); free(rp);
    }
    plist_free(root);
    return 0;
}

void patch_set_free(struct patch_set *s)
{
    for (size_t i = 0; i < s->n_ops; i++) {
        free(s->ops[i].expect);
        free(s->ops[i].replace);
    }
    free(s->ops);
    memset(s, 0, sizeof(*s));
}

int patch_verify(const char *target, const struct patch_set *s)
{
    if (s->sha256[0]) {
        char got[65];
        if (patch_sha256_file(target, got) != 0) return -1;
        if (strcmp(got, s->sha256)) {
            log_error("sha256 mismatch\n  table %s\n  file  %s", s->sha256, got);
            return -1;
        }
    }

    FILE *f = fopen(target, "rb");
    if (!f) return -1;
    int bad = 0;
    for (size_t i = 0; i < s->n_ops; i++) {
        const struct patch_op *op = &s->ops[i];
        uint8_t *buf = malloc(op->expect_len);
        fseek(f, (long)op->offset, SEEK_SET);
        size_t got = fread(buf, 1, op->expect_len, f);
        if (got != op->expect_len || memcmp(buf, op->expect, op->expect_len)) {
            char exp_hex[128] = {0};
            char got_hex[128] = {0};
            for (size_t k = 0; k < op->expect_len && k < 60; k++) sprintf(exp_hex + k * 2, "%02x", op->expect[k]);
            for (size_t k = 0; k < got && k < 60; k++) sprintf(got_hex + k * 2, "%02x", buf[k]);
            log_error("op %zu @0x%zx: expected %s, got %s", i, op->offset, exp_hex, got_hex);
            bad++;
        }
        free(buf);
    }
    fclose(f);
    return bad ? -1 : 0;
}

int patch_apply(const char *target, const struct patch_set *s, int dry_run)
{
    log_info("patching %s (%s: %s)", target, s->build, s->description);

    if (patch_verify(target, s) != 0) {
        FILE *f = fopen(target, "rb");
        int already = (f != NULL && s->n_ops > 0);
        if (f) {
            for (size_t i = 0; i < s->n_ops; i++) {
                const struct patch_op *op = &s->ops[i];
                if (op->replace_len == 0) continue;
                uint8_t *buf = malloc(op->replace_len);
                if (!buf) { already = 0; break; }
                fseek(f, (long)op->offset, SEEK_SET);
                if (fread(buf, 1, op->replace_len, f) != op->replace_len
                    || memcmp(buf, op->replace, op->replace_len) != 0)
                    already = 0;
                free(buf);
                if (!already) break;
            }
            fclose(f);
        }
        if (already) {
            log_info("%s is already patched", target);
            return 0;
        }
        log_error("verification failed — build mismatch");
        return -1;
    }
    if (dry_run) { log_info("dry run: %zu ops verified, nothing written", s->n_ops); return 0; }

    char bak[1024];
    snprintf(bak, sizeof(bak), "%s.bak", target);
    if (access(bak, F_OK) != 0) {
        char cmd[2200];
        snprintf(cmd, sizeof(cmd), "cp -p '%s' '%s'", target, bak);
        if (system(cmd) != 0) { log_error("backup failed"); return -1; }
    }

    int fd = open(target, O_RDWR);
    if (fd < 0) { log_error("open: %s", strerror(errno)); return -1; }
    for (size_t i = 0; i < s->n_ops; i++) {
        const struct patch_op *op = &s->ops[i];
        if (pwrite(fd, op->replace, op->replace_len, (off_t)op->offset)
            != (ssize_t)op->replace_len) {
            log_error("write op %zu failed: %s", i, strerror(errno));
            close(fd);
            return -1;
        }
    }
    fsync(fd);
    close(fd);
    log_info("applied %zu ops; original at %s", s->n_ops, bak);
    return 0;
}

int patch_gen(const char *old_path, const char *new_path,
              const char *build, const char *product, const char *out_path)
{
    FILE *a = fopen(old_path, "rb"), *b = fopen(new_path, "rb");
    if (!a || !b) { if (a) fclose(a); if (b) fclose(b); return -1; }
    fseek(a, 0, SEEK_END); fseek(b, 0, SEEK_END);
    long la = ftell(a), lb = ftell(b);
    if (la != lb) log_warn("size differs %ld vs %ld", la, lb);
    long len = la < lb ? la : lb;
    rewind(a); rewind(b);

    uint8_t *ba = malloc((size_t)len), *bb = malloc((size_t)len);
    if (fread(ba, 1, (size_t)len, a) != (size_t)len ||
        fread(bb, 1, (size_t)len, b) != (size_t)len) {
        free(ba); free(bb); fclose(a); fclose(b); return -1;
    }
    fclose(a); fclose(b);

    plist_t root = plist_new_dict();
    plist_dict_set_item(root, "Build", plist_new_string(build));
    plist_dict_set_item(root, "Product", plist_new_string(product));
    char sha[65];
    if (patch_sha256_file(old_path, sha) == 0)
        plist_dict_set_item(root, "SHA256", plist_new_string(sha));
    plist_dict_set_item(root, "Description", plist_new_string("generated diff"));

    plist_t ops = plist_new_array();
    for (long i = 0; i < len; ) {
        if (ba[i] == bb[i]) { i++; continue; }
        long start = i, end = i;
        while (end < len && ba[end] != bb[end] && (end - start) < GEN_MAX_RUN) end++;

        long ctx = start - GEN_CONTEXT;
        if (ctx < 0) ctx = 0;
        char *ex = malloc(((size_t)(end - ctx)) * 2 + 1);
        char *rp = malloc(((size_t)(end - ctx)) * 2 + 1);
        for (long k = ctx; k < end; k++) sprintf(ex + (k - ctx) * 2, "%02x", ba[k]);
        ex[(end - ctx) * 2] = 0;
        for (long k = ctx; k < end; k++) sprintf(rp + (k - ctx) * 2, "%02x", bb[k]);
        rp[(end - ctx) * 2] = 0;

        plist_t op = plist_new_dict();
        plist_dict_set_item(op, "Offset", plist_new_uint((uint64_t)ctx));
        plist_dict_set_item(op, "Expect", plist_new_string(ex));
        plist_dict_set_item(op, "Replace", plist_new_string(rp));
        plist_array_append_item(ops, op);
        free(ex); free(rp);
        i = end;
    }
    plist_dict_set_item(root, "Patches", ops);
    free(ba); free(bb);

    char *xml = NULL; uint32_t xn = 0;
    plist_to_xml(root, &xml, &xn);
    plist_free(root);
    FILE *o = fopen(out_path, "w");
    if (!o) { free(xml); return -1; }
    fwrite(xml, 1, xn, o);
    fclose(o);
    free(xml);
    log_info("wrote %s (%u bytes of xml)", out_path, xn);
    return 0;
}
