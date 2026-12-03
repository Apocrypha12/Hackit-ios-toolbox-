#include "util/config.h"
#include "util/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define MAX_ENTRIES 64

static struct { char k[64], v[512]; } g_e[MAX_ENTRIES];
static int g_n;
static int g_loaded;

int config_path(char *out, size_t n)
{
    const char *x = getenv("XDG_CONFIG_HOME");
    if (x) snprintf(out, n, "%s/hackit/config", x);
    else {
        const char *h = getenv("HOME");
        snprintf(out, n, "%s/.config/hackit/config", h ? h : "/tmp");
    }
    return 0;
}

int config_load(void)
{
    if (g_loaded) return 0;
    g_loaded = 1;

    char p[512], line[640];
    config_path(p, sizeof(p));
    FILE *f = fopen(p, "r");
    if (!f) return 0;

    while (fgets(line, sizeof(line), f) && g_n < MAX_ENTRIES) {
        char *eq = strchr(line, '=');
        if (!eq || line[0] == '#') continue;
        *eq++ = 0;
        char *nl = strchr(eq, '\n');
        if (nl) *nl = 0;
        snprintf(g_e[g_n].k, sizeof(g_e[g_n].k), "%.*s", (int)(sizeof(g_e[g_n].k) - 1), line);
        snprintf(g_e[g_n].v, sizeof(g_e[g_n].v), "%s", eq);
        g_n++;
    }
    fclose(f);
    return 0;
}

const char *config_get(const char *key, const char *dflt)
{
    config_load();

    /* Env override: HACKIT_TSS_URL for tss.url, etc. */
    char env[96];
    snprintf(env, sizeof(env), "HACKIT_");
    for (const char *p = key; *p; p++)
        snprintf(env + strlen(env), sizeof(env) - strlen(env), "%c",
                 (*p == '.') ? '_' : (char)((*p >= 'a' && *p <= 'z') ? *p - 32 : *p));
    const char *e = getenv(env);
    if (e) return e;

    for (int i = 0; i < g_n; i++)
        if (!strcmp(g_e[i].k, key)) return g_e[i].v;
    return dflt;
}

int config_set(const char *key, const char *value)
{
    config_load();
    for (int i = 0; i < g_n; i++)
        if (!strcmp(g_e[i].k, key)) {
            snprintf(g_e[i].v, sizeof(g_e[i].v), "%s", value);
            goto write;
        }
    if (g_n >= MAX_ENTRIES) return -1;
    snprintf(g_e[g_n].k, sizeof(g_e[g_n].k), "%s", key);
    snprintf(g_e[g_n].v, sizeof(g_e[g_n].v), "%s", value);
    g_n++;
write:;
    char p[512], tmp[560];
    config_path(p, sizeof(p));
    snprintf(tmp, sizeof(tmp), "%s.tmp", p);
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", p);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = 0; mkdir(dir, 0700); }

    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    for (int i = 0; i < g_n; i++) fprintf(f, "%s=%s\n", g_e[i].k, g_e[i].v);
    fclose(f);
    return rename(tmp, p);
}

void config_dump(void)
{
    config_load();
    for (int i = 0; i < g_n; i++) printf("%s=%s\n", g_e[i].k, g_e[i].v);
}
