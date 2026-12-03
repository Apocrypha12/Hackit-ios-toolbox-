#include "util/log.h"

#include <string.h>
#include <time.h>

static enum log_level g_level = L_INFO;
static int g_json = 0;

void log_set_level(enum log_level l) { g_level = l; }
void log_set_json(int on) { g_json = on; }

void log_msg(enum log_level l, const char *fmt, ...)
{
    if (l < g_level) return;
    static const char *tag[] = { "DBG", "INF", "WRN", "ERR" };
    FILE *out = g_json ? stderr : (l >= L_WARN ? stderr : stdout);

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    fprintf(out, "[%3ld.%03ld] %s ", (long)ts.tv_sec, ts.tv_nsec / 1000000, tag[l]);

    va_list ap;
    va_start(ap, fmt);
    vfprintf(out, fmt, ap);
    va_end(ap);
    fputc('\n', out);
    fflush(out);
}
