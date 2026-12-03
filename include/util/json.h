#ifndef JSON_H
#define JSON_H
#include <plist/plist.h>

void json_init(const char *tool);
void json_field(const char *key, const char *fmt, ...);
void json_plist(const char *key, plist_t v);
void json_emit(void);
#endif
