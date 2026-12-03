/* chip_db.h — SoC capability model + checkm8 platform data.
 *
 * Single source of truth: classification, SEP state and the per-CPID
 * exploit constants all live in one row so the exploit and the preflight
 * can never disagree.  Offsets are from gaster.c; the c8[]/usb[] vectors
 * are from ipwndfu's checkm8.py constant tables.
 */
#ifndef CHIP_DB_H
#define CHIP_DB_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

enum exploit_class {
    EXPLOIT_NONE = 0,
    EXPLOIT_LIMERA1N,
    EXPLOIT_CHECKM8_32,
    EXPLOIT_CHECKM8_64,
};

enum sep_state {
    SEP_UNKNOWN = 0,
    SEP_NOT_PRESENT,
    SEP_PRESENT_PATCHED,
    SEP_REPLAY_ONLY,
};

/* One ROP callback slot: call gadget, passing val. */
struct rop_cb { uint64_t gadget, val; };

struct chip_db_entry {
    uint32_t          cpid;
    uint32_t          bdid;          /* 0 = wildcard across boards */
    const char       *soc;
    const char       *hw_model;
    enum exploit_class cls;
    enum sep_state    sep;
    bool              sep_dp_mitigation;
    uint32_t          ramdisk_supported_ios_min;

    /* ---- checkm8 platform data; zero unless cls == EXPLOIT_CHECKM8_64
     * and the row has published constants (c8[0] != 0). ----
     * large_leak > 0 selects the A7 groom shape; otherwise hole/leak are
     * used.  overwrite_pad is the zero prefix length of the corruption
     * buffer.  hif is the handle_interface_request address used by the
     * x7 trampoline. */
    uint32_t          overwrite_pad;
    int               large_leak;
    int               hole;
    int               leak;
    uint64_t          insecure_memory_base;
    uint64_t          payload_dest;
    uint64_t          rop_dest;
    uint64_t          nop_gadget;
    uint64_t          func_gadget;
    uint64_t          hif;
    const struct rop_cb *cb;
    size_t            n_cb;
    uint64_t          c8[8];         /* checkm8 payload constants */
    uint64_t          usb[6];        /* usb_0xA1_2 payload constants */

    /* ---- gaster offsets, retained for the external backend ---- */
    uint32_t          config_overwrite_pad;
    uint32_t          config_hole;
    uint64_t          patch_addr;
    uint64_t          memcpy_addr;
    uint64_t          aes_crypto_cmd;
    uint64_t          boot_tramp_end;
    uint64_t          gUSBSerialNumber;
    uint64_t          dfu_handle_request;
    uint64_t          usb_core_do_transfer;
    uint64_t          dfu_handle_bus_reset;
    uint64_t          handle_interface_request;
    uint64_t          usb_create_string_descriptor;
    uint64_t          usb_serial_number_string_descriptor;
    uint64_t          ttbr0_addr;
    uint64_t          tlbi;
    uint64_t          write_ttbr0;
    uint64_t          ttbr0_vrom_off;
    uint64_t          ttbr0_sram_off;
};

const struct chip_db_entry *chip_db_lookup(uint32_t cpid, uint32_t bdid);
const struct chip_db_entry *chip_db_lookup_by_model(const char *hw_model);
size_t chip_db_count(void);
const struct chip_db_entry *chip_db_at(size_t idx);
const char *exploit_class_name(enum exploit_class c);
const char *sep_state_name(enum sep_state s);
int chip_db_has_platform(const struct chip_db_entry *c);

#endif /* CHIP_DB_H */
