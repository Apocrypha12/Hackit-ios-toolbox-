#include <plist/plist.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static plist_t roundtrip(plist_t in)
{
    char *bin = NULL; uint32_t n = 0;
    plist_to_bin(in, &bin, &n);
    plist_t out = NULL;
    plist_from_memory(bin, n, &out, NULL);
    free(bin);
    return out;
}

int main(void)
{
    plist_t d = plist_new_dict();
    uint8_t blob[64];
    for (int i = 0; i < 64; i++) blob[i] = (uint8_t)(i * 7);
    plist_dict_set_item(d, "HandshakeRequestMessage",
                        plist_new_data((char *)blob, sizeof(blob)));

    plist_t rt = roundtrip(d);
    assert(rt);

    plist_t a = plist_dict_get_item(d,  "HandshakeRequestMessage");
    plist_t b = plist_dict_get_item(rt, "HandshakeRequestMessage");
    assert(a && b);

    uint64_t al = 0, bl = 0;
    char *ad = NULL, *bd = NULL;
    plist_get_data_val(a, &ad, &al);
    plist_get_data_val(b, &bd, &bl);

    int ok = (al == bl) && (memcmp(ad, bd, al) == 0);
    printf("test_nonce_fidelity: %s (%llu bytes)\n",
           ok ? "pass" : "FAIL — data re-encoded", (unsigned long long)al);
    free(ad); free(bd);
    plist_free(rt);
    plist_free(d);
    return ok ? 0 : 1;
}
