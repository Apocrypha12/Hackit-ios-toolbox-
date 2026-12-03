/*
 * test_chip_db.c -- Chip database lookup tests.
 *
 * Exercises chip_db_lookup against the static CPID table built into
 * src/device/chip_db.c.
 */

#include "test_framework.h"

#include "device/chip_db.h"

#include <string.h>

static void test_chip_db_a9_tsmc(void)
{
    const struct chip_db_entry *c = chip_db_lookup(0x8000, 0);
    ASSERT_NOTNULL(c);
    ASSERT_EQ(c->cls, EXPLOIT_CHECKM8_64);
    ASSERT(strstr(c->soc, "A9") != NULL);
}

static void test_chip_db_a9_samsung(void)
{
    const struct chip_db_entry *c = chip_db_lookup(0x8003, 0);
    ASSERT_NOTNULL(c);
    ASSERT_EQ(c->cls, EXPLOIT_CHECKM8_64);
}

static void test_chip_db_a11(void)
{
    const struct chip_db_entry *c = chip_db_lookup(0x8015, 0);
    ASSERT_NOTNULL(c);
    ASSERT_EQ(c->cls, EXPLOIT_CHECKM8_64);
    ASSERT(strstr(c->soc, "A11") != NULL);
}

static void test_chip_db_a12(void)
{
    const struct chip_db_entry *c = chip_db_lookup(0x8020, 0);
    ASSERT_NOTNULL(c);
    ASSERT_EQ(c->cls, EXPLOIT_NONE);
}

static void test_chip_db_a14(void)
{
    const struct chip_db_entry *c = chip_db_lookup(0x8101, 0);
    ASSERT_NOTNULL(c);
    ASSERT_EQ(c->cls, EXPLOIT_NONE);
}

static void test_chip_db_unknown(void)
{
    ASSERT_NULL(chip_db_lookup(0xDEAD, 0));
}

static void test_chip_db_zero(void)
{
    ASSERT_NULL(chip_db_lookup(0x0000, 0));
}

void run_chip_db_tests(void)
{
    printf("--- Section 2: Chip database ---\n");
    test_chip_db_a9_tsmc();
    test_chip_db_a9_samsung();
    test_chip_db_a11();
    test_chip_db_a12();
    test_chip_db_a14();
    test_chip_db_unknown();
    test_chip_db_zero();
}
