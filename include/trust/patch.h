/* patch.h — version-pinned binary patch tables.
 * Tables are plists keyed by build, with expected bytes at every offset so a
 * wrong build fails loudly instead of writing a nop into the wrong function.
 */
#ifndef PATCH_H
#define PATCH_H

#include <stdint.h>
#include <stddef.h>

struct patch_op {
    size_t   offset;
    uint8_t *expect;
    size_t   expect_len;
    uint8_t *replace;
    size_t   replace_len;
};

struct patch_set {
    char  build[24];
    char  product[48];
    char  sha256[65];
    char  description[192];
    char  source[256];
    struct patch_op *ops;
    size_t n_ops;
};

/* dir defaults to $TR4MPASS_PATCH_DIR or ./patches */
const char *patch_dir(void);
int  patch_load(const char *build, struct patch_set *out);
void patch_set_free(struct patch_set *s);
int  patch_apply(const char *target, const struct patch_set *s, int dry_run);
int  patch_verify(const char *target, const struct patch_set *s);
int  patch_gen(const char *old_path, const char *new_path,
               const char *build, const char *product, const char *out_path);
int  patch_sha256_file(const char *path, char out[65]);

#endif
