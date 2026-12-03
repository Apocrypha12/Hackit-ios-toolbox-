#ifndef REDACT_H
#define REDACT_H

#include <stddef.h>
#include <plist/plist.h>

int redact_init(void);
const char *redact(const char *in);
void redact_plist(plist_t d);

#endif
