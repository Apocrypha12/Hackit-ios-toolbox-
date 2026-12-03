#ifndef TOOLS_SHIM_H
#define TOOLS_SHIM_H

struct shim {
    const char *name;
    const char *path;
    const char *version;
};

/* Resolve tool path: config_key -> PATH -> hard fail. Records s->path. */
int shim_resolve(struct shim *s, const char *config_key);

/* Run tool via fork/execv, prefixing every output line with [name version path],
 * logging "tool=<name> version=<v> path=<p>" to logfile before exec, and
 * translating exit code through map_exit. */
int shim_run(const struct shim *s, char *const argv[],
             int (*map_exit)(int), int json);

#endif
