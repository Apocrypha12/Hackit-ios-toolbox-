#include "test_framework.h"
#include "trust/manifest.h"

#include <plist/plist.h>

static plist_t make_bm(void)
{
    plist_t bm = plist_new_dict();
    plist_t ids = plist_new_array();

    /* identity 0: same cpid, wrong board */
    plist_t a = plist_new_dict();
    plist_dict_set_item(a, "ApChipID",  plist_new_uint(0x8015));
    plist_dict_set_item(a, "ApBoardID", plist_new_uint(0x0C));
    plist_dict_set_item(a, "ProductType", plist_new_string("iPhone10,3"));
    plist_array_append_item(ids, a);

    /* identity 1: same cpid, right board */
    plist_t b = plist_new_dict();
    plist_dict_set_item(b, "ApChipID",  plist_new_uint(0x8015));
    plist_dict_set_item(b, "ApBoardID", plist_new_uint(0x0E));
    plist_dict_set_item(b, "ProductType", plist_new_string("iPhone10,6"));
    plist_array_append_item(ids, b);

    plist_dict_set_item(bm, "BuildIdentities", ids);
    return bm;
}

void run_manifest_tests(void)
{
    plist_t bm = make_bm();

    plist_t hit = manifest_identity(bm, 0x8015, 0x0E, "iPhone10,6");
    ASSERT_NOTNULL(hit);
    plist_free(hit);

    /* exact board required when supplied */
    ASSERT_NULL(manifest_identity(bm, 0x8015, 0x0F, NULL));

    /* bdid 0 wildcards -- this is what the chip table used to pass */
    hit = manifest_identity(bm, 0x8015, 0, NULL);
    ASSERT_NOTNULL(hit);
    plist_free(hit);

    /* wildcard still honours product */
    hit = manifest_identity(bm, 0x8015, 0, "iPhone10,6");
    ASSERT_NOTNULL(hit);
    plist_free(hit);

    /* wrong product still rejected */
    ASSERT_NULL(manifest_identity(bm, 0x8015, 0x0E, "iPhone10,3"));

    plist_free(bm);
}
