#ifndef IPSW_H
#define IPSW_H

#include <libplist/libplist.h>

/* Split so the manifest can be read before component extraction needs it. */
int ipsw_extract(const char *ipsw_path, const char *work_dir, char *dir, size_t dn);
int ipsw_components(const char *ipsw_dir, const char *work_dir, plist_t ident);
int ipsw_mount_dmg(const char *dmg, const char *mnt);
int ipsw_umount(const char *mnt);

#endif
