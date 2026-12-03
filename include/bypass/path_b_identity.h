#ifndef PATH_B_IDENTITY_H
#define PATH_B_IDENTITY_H

#include <plist/plist.h>

/* Returns a record dict populated from the daemon's own activation info. */
int path_b_identity_run(const char *udid, const char *ca_bundle, plist_t *record_out);

#endif
