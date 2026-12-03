#include "trust/manifest.h"
#include "util/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BMP "BuildManifest.plist"

plist_t manifest_load(const char *ipsw_dir)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/" BMP, ipsw_dir);
    FILE *f = fopen(path, "rb");
    if (!f) { log_error("no %s", path); return NULL; }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    char *b = malloc((size_t)n);
    if (!b || fread(b, 1, (size_t)n, f) != (size_t)n) { free(b); fclose(f); return NULL; }
    fclose(f);
    plist_t p = NULL;
    if (plist_from_memory(b, (uint32_t)n, &p, NULL) != PLIST_ERR_SUCCESS) { free(b); return NULL; }
    free(b);
    return p;
}

static uint64_t as_uint(plist_t dict, const char *key)
{
    plist_t v = plist_dict_get_item(dict, key);
    if (!v) return UINT64_MAX;
    uint64_t out = UINT64_MAX;
    if (plist_get_node_type(v) == PLIST_UINT) plist_get_uint_val(v, &out);
    return out;
}

plist_t manifest_identity(plist_t bm, uint32_t cpid, uint32_t bdid, const char *product)
{
    plist_t ids = plist_dict_get_item(bm, "BuildIdentities");
    if (!ids) return NULL;
    uint32_t n = plist_array_get_size(ids);
    for (uint32_t i = 0; i < n; i++) {
        plist_t id = plist_array_get_item(ids, i);
        if (as_uint(id, "ApChipID") != cpid) continue;
        if (bdid && as_uint(id, "ApBoardID") != bdid) continue;
        plist_t pt = plist_dict_get_item(id, "ProductType");
        if (pt && product) {
            char *s = NULL; plist_get_string_val(pt, &s);
            int match = s && !strcmp(s, product);
            free(s);
            if (!match) continue;
        }
        return plist_copy(id);
    }
    return NULL;
}

int manifest_extract_component(const char *ipsw_dir, plist_t id,
                               const char *name, const char *out_path)
{
    plist_t man = plist_dict_get_item(id, "Manifest");
    plist_t e = man ? plist_dict_get_item(man, name) : NULL;
    if (!e) { log_error("identity has no %s", name); return -1; }
    plist_t info = plist_dict_get_item(e, "Info");
    plist_t p = info ? plist_dict_get_item(info, "Path") : NULL;
    if (!p) { log_error("%s has no Info.Path", name); return -1; }

    char *rel = NULL; plist_get_string_val(p, &rel);
    char src[1024];
    snprintf(src, sizeof(src), "%s/%s", ipsw_dir, rel);
    free(rel);

    char cmd[4096];
    snprintf(cmd, sizeof(cmd), "img4 -i '%s' -o '%s' 2>/dev/null || cp '%s' '%s'",
             src, out_path, src, out_path);
    int rc = system(cmd);
    return rc == 0 ? 0 : -1;
}
