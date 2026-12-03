#include "test_framework.h"
#include "trust/trustcache.h"

#include <stdlib.h>
#include <string.h>

static void expect_bytes(const char *path, const uint8_t *want, size_t n)
{
    FILE *f = fopen(path, "rb");
    ASSERT_NOTNULL(f);
    if (!f) return;
    uint8_t got[128];
    size_t r = fread(got, 1, sizeof got, f);
    fclose(f);
    ASSERT_EQ(r, n);
    ASSERT_MEM_EQ(got, want, n);
}

void run_trustcache_tests(void)
{
    struct tc_entry e[2];
    memset(e, 0, sizeof e);
    for (int i = 0; i < 20; i++) e[0].cdhash[i] = (uint8_t)(0xA0 + i);
    e[0].hash_type = 2;
    e[1] = e[0];
    e[1].flags = 4;

    const char *p1 = "/tmp/tc_v1.bin";
    ASSERT_EQ(tc_build(e, 1, TC_V1, NULL, p1), 0);

    uint8_t want1[32];
    want1[0] = 0x42; want1[1] = 0xC4; want1[2] = 0xB0; want1[3] = 0xE3;
    want1[4] = 1; want1[5] = 0; want1[6] = 0; want1[7] = 0;
    memcpy(want1 + 8, e[0].cdhash, 20);
    want1[28] = 2; want1[29] = 0;
    expect_bytes(p1, want1, 30);
    remove(p1);

    /* V2 inserts a uuid between magic and count. */
    uint8_t uuid[16];
    memset(uuid, 0x5A, sizeof uuid);
    const char *p2 = "/tmp/tc_v2.bin";
    ASSERT_EQ(tc_build(e, 2, TC_V2, uuid, p2), 0);

    uint8_t want2[72];
    want2[0] = 0x43; want2[1] = 0xC4; want2[2] = 0xB0; want2[3] = 0xE3;
    memcpy(want2 + 4, uuid, 16);
    want2[20] = 2; want2[21] = 0; want2[22] = 0; want2[23] = 0;
    memcpy(want2 + 24, e[0].cdhash, 20);
    want2[44] = 2; want2[45] = 0;
    memcpy(want2 + 46, e[1].cdhash, 20);
    want2[66] = 2; want2[67] = 4;
    expect_bytes(p2, want2, 68);
    remove(p2);

    ASSERT_EQ(tc_build(e, 0, TC_V1, NULL, "/tmp/tc_empty.bin"), -1);
    ASSERT_EQ(tc_build(e, 1, (enum tc_version)7, NULL, "/tmp/tc_bad.bin"), -1);
}
