#ifndef IMG4_H
#define IMG4_H

#include <stddef.h>

/* Re-wrap a payload with its TSS manifest. Delegates to whichever tool is
 * present; writing DER by hand gets the tag classes wrong often enough that
 * it isn't worth it. */
int img4_repack(const char *payload, const char *ticket_path, const char *out);
int img4_available(char *msg, size_t n);
int img4_strip(const char *in, const char *out);

#endif
