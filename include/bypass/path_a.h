#ifndef PATH_A_H
#define PATH_A_H

#include <stdint.h>

struct pa_opts {
    const char *udid;
    const char *ipsw_path;    /* the .ipsw file */
    const char *record;
    const char *tss_url;
    const char *nonce_hex;
    const char *work_dir;
    int resume;
    int dry_run;
    int yes;
};

int pa_run(const struct pa_opts *o);

#endif
