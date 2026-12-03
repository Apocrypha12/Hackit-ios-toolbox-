#ifndef PATH_B_H
#define PATH_B_H

struct pb_opts {
    const char *udid;
    const char *record_path;   /* NULL = fetch from albert */
    const char *out_record;    /* save fetched record here */
    const char *signing_key;
    int sign;
    int dry_run;
};

int path_b_run(const struct pb_opts *o);

#endif
