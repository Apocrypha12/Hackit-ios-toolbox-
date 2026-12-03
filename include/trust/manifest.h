#ifndef MANIFEST_H
#define MANIFEST_H

#include <plist/plist.h>
#include <stdint.h>

/* Returns the BuildIdentities entry matching board/chip/product, or NULL.
 * The caller owns the returned copy. */
plist_t manifest_identity(plist_t build_manifest, uint32_t cpid, uint32_t bdid,
                          const char *product_type);
plist_t manifest_load(const char *ipsw_dir);
int     manifest_extract_component(const char *ipsw_dir, plist_t manifest,
                                   const char *name, const char *out_path);

#endif
