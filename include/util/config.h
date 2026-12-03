#ifndef CONFIG_H
#define CONFIG_H

#include <stddef.h>

/* Defaults live in a file, not the environment. Env still wins so CI and
 * one-off runs stay overridable. */
int  config_load(void);
const char *config_get(const char *key, const char *dflt);
int  config_set(const char *key, const char *value);
int  config_path(char *out, size_t n);
void config_dump(void);

#endif
