#ifndef TRUSTCACHE_H
#define TRUSTCACHE_H

#include <stdint.h>
#include <stddef.h>

enum tc_version { TC_V1 = 1, TC_V2 = 2 };

struct tc_entry {
    uint8_t cdhash[20];
    uint8_t hash_type;   /* 1 = SHA1, 2 = SHA256 */
    uint8_t flags;
};

int tc_add_from_file(struct tc_entry **entries, size_t *n, const char *path);
int tc_build(struct tc_entry *entries, size_t n, enum tc_version v,
             const uint8_t uuid[16], const char *out_path);
int tc_wrap(const char *raw, const char *out_path);

#endif
