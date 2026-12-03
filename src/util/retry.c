#include "util/retry.h"
#include "util/log.h"

#include <stdlib.h>
#include <unistd.h>

static int backoff_ms(const struct retry_policy *p, int attempt)
{
    long ms = (long)p->base_ms << attempt;
    if (ms > p->max_ms) ms = p->max_ms;
    if (p->jitter_pct) {
        long span = ms * p->jitter_pct / 100;
        if (span > 0) ms += (rand() % (2 * span + 1)) - span;
    }
    return ms < 0 ? 0 : (int)ms;
}

int retry_run(const struct retry_policy *p, retry_fn fn, void *ctx)
{
    int rc = -1;
    for (int i = 0; i < p->attempts; i++) {
        if (i) {
            int ms = backoff_ms(p, i - 1);
            log_warn("retry %d/%d in %d ms", i, p->attempts - 1, ms);
            usleep((useconds_t)ms * 1000);
        }
        rc = fn(ctx);
        if (rc == 0) return 0;
    }
    return rc;
}
