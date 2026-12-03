#include "util/json.h"
#include "util/redact.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *g_buf;
static size_t g_len, g_cap;
static int g_first = 1;

static void put(const char *s)
{
    size_t n = strlen(s);
    if (g_len + n + 2 > g_cap) {
        g_cap = (g_cap + n + 2) * 2;
        g_buf = realloc(g_buf, g_cap);
    }
    memcpy(g_buf + g_len, s, n);
    g_len += n;
    g_buf[g_len] = 0;
}

static void esc(const char *s)
{
    put("\"");
    for (; *s; s++) {
        switch (*s) {
        case '"':  put("\\\""); break;
        case '\\': put("\\\\"); break;
        case '\n': put("\\n");  break;
        default:   { char c[2] = {*s, 0}; put(c); }
        }
    }
    put("\"");
}

void json_init(const char *tool)
{
    g_len = 0;
    if (g_cap < 256) { g_cap = 256; g_buf = realloc(g_buf, g_cap); }
    g_buf[0] = 0;
    put("{\"tool\":"); esc(tool);
    g_first = 0;
}

void json_field(const char *key, const char *fmt, ...)
{
    char val[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(val, sizeof(val), fmt, ap);
    va_end(ap);

    if (!g_first) put(",");
    g_first = 0;
    esc(key);
    put(":");
    esc(redact(val));
}

void json_plist(const char *key, plist_t v)
{
    if (!g_first) put(",");
    g_first = 0;
    esc(key);
    put(":");
    char *xml = NULL; uint32_t n = 0;
    if (v) { plist_to_xml(v, &xml, &n); esc(xml); free(xml); }
    else put("null");
}

void json_emit(void)
{
    put("}\n");
    fputs(g_buf, stdout);
    fflush(stdout);
}
