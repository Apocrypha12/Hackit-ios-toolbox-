#include "util/logfile.h"
#include "util/log.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static FILE *g_f;
static char g_path[512];

int logfile_open(const char *dir, const char *udid)
{
    mkdir(dir, 0700);
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    snprintf(g_path, sizeof(g_path), "%s/%s-%04d%02d%02d-%02d%02d%02d.log",
             dir, udid ? udid : "session",
             tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec);
    g_f = fopen(g_path, "a");
    if (!g_f) { log_warn("cannot open %s", g_path); return -1; }
    chmod(g_path, 0600);
    return 0;
}

void logfile_write(const char *fmt, ...)
{
    if (!g_f) return;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    fprintf(g_f, "%ld.%03ld ", (long)ts.tv_sec, ts.tv_nsec / 1000000);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_f, fmt, ap);
    va_end(ap);
    fputc('\n', g_f);
    fflush(g_f);
}

void logfile_close(void)
{
    if (g_f) { fclose(g_f); g_f = NULL; }
}
