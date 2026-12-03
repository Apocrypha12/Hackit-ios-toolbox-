#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static char *slurp(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *b = malloc((size_t)sz + 1);
    if (b && fread(b, 1, (size_t)sz, f) != (size_t)sz) { free(b); b = NULL; }
    fclose(f);
    if (b) { b[sz] = 0; *n = (size_t)sz; }
    return b;
}

uint8_t *mock_curl_replay(const char *tag, size_t *out_len)
{
    const char *dir = getenv("TR4MPASS_CAPTURE_DIR");
    if (!dir) { fprintf(stderr, "mock: TR4MPASS_CAPTURE_DIR unset\n"); return NULL; }
    char path[512];
    snprintf(path, sizeof(path), "%s/%s.bin", dir, tag);
    uint8_t *b = (uint8_t *)slurp(path, out_len);
    if (!b) fprintf(stderr, "mock: no capture for %s (%s)\n", tag, path);
    return b;
}
