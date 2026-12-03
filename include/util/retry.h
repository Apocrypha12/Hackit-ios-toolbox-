#ifndef RETRY_H
#define RETRY_H

/* One backoff policy instead of an ad-hoc loop in every module. */
typedef int (*retry_fn)(void *ctx);

struct retry_policy {
    int attempts;       /* total tries, including the first */
    int base_ms;
    int max_ms;
    int jitter_pct;
};

int retry_run(const struct retry_policy *p, retry_fn fn, void *ctx);

#endif
