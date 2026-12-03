#include "exploit/exploit.h"
#include "exploit/exploit_backend.h"
#include "exploit/dfu_proto.h"
/*
 * mock_hw_stubs.c -- Stubs for hardware-specific routines that the test
 * binary does not include (everything under src/exploit and
 * src/device/usb_dfu.c).
 *
 * The mock test build excludes those real implementations because they
 * call directly into libusb with chip-specific offsets.  Tests that
 * drive Path A / Path B orchestration need *some* symbol to link
 * against, so by default the stubs succeed quickly.
 */

#include "mock_internal.h"

#include "device/device.h"
#include "device/usb_dfu.h"
#include "exploit/checkm8.h"
#include "exploit/dfu_proto.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Phase 3: let tests force checkm8_exploit / checkm8_verify_pwned to
 * return specific values without faulting the rest of the pipeline. */
static int g_checkm8_exploit_result        = 0;   /* 0 = success */
static int g_checkm8_exploit_result_set    = 0;
static int g_checkm8_verify_pwned_result   = 1;   /* 1 = pwned */
static int g_checkm8_verify_pwned_set      = 0;

void mock_checkm8_set_exploit_result(int result)
{
    g_checkm8_exploit_result     = result;
    g_checkm8_exploit_result_set = 1;
}

void mock_checkm8_set_verify_pwned_result(int result)
{
    g_checkm8_verify_pwned_result = result;
    g_checkm8_verify_pwned_set    = 1;
}

void mock_checkm8_reset(void)
{
    g_checkm8_exploit_result      = 0;
    g_checkm8_exploit_result_set  = 0;
    g_checkm8_verify_pwned_result = 1;
    g_checkm8_verify_pwned_set    = 0;
}

/* ------------------------------------------------------------------ */
/* src/exploit/checkm8.c                                              */
/* ------------------------------------------------------------------ */

int checkm8_exploit(device_info_t *dev)
{
    mock_log_append("checkm8_exploit");
    if (!dev)
        return -1;
    if (g_checkm8_exploit_result_set)
        return g_checkm8_exploit_result;
    return 0;
}

int checkm8_verify_pwned(device_info_t *dev)
{
    mock_log_append("checkm8_verify_pwned");
    if (!dev)
        return -1;
    if (g_checkm8_verify_pwned_set)
        return g_checkm8_verify_pwned_result;
    return 1;
}

int checkm8_stage_reset(exploit_ctx_t *ctx)  { (void)ctx; return 0; }
int checkm8_stage_setup(exploit_ctx_t *ctx)  { (void)ctx; return 0; }
int checkm8_stage_spray(exploit_ctx_t *ctx)  { (void)ctx; return 0; }
int checkm8_stage_patch(exploit_ctx_t *ctx)  { (void)ctx; return 0; }

/* ------------------------------------------------------------------ */
/* src/device/usb_dfu.c                                               */
/* ------------------------------------------------------------------ */

int usb_dfu_init(void)    { return 0; }
void usb_dfu_cleanup(void) {}

int usb_dfu_find(libusb_device_handle **handle, uint8_t *iserial_out)
{
    if (handle) *handle = NULL;
    if (iserial_out) *iserial_out = 3;
    mock_log_append("usb_dfu_find");
    return 0;
}

int usb_dfu_read_info(libusb_device_handle *handle, uint8_t iserial_hint,
                      uint32_t *cpid, uint64_t *ecid,
                      char *serial, size_t serial_len)
{
    (void)handle;
    (void)iserial_hint;
    if (cpid)   *cpid = 0x8015;
    if (ecid)   *ecid = 0x001A2B3C4D5E6F70ULL;
    if (serial && serial_len > 0)
        snprintf(serial, serial_len,
                 "CPID:8015 CPRV:11 BDID:0C ECID:001A2B3C4D5E6F70");
    return 0;
}

int usb_dfu_send(libusb_device_handle *handle, const void *data, size_t len)
{
    (void)handle; (void)data; (void)len;
    return 0;
}

int usb_dfu_recv(libusb_device_handle *handle, void *buf, size_t len,
                 size_t *actual)
{
    (void)handle; (void)buf; (void)len;
    if (actual) *actual = 0;
    return 0;
}

void usb_dfu_close(libusb_device_handle *handle)
{
    (void)handle;
    mock_log_append("usb_dfu_close");
}

/* ------------------------------------------------------------------ */
/* src/exploit/dfu_proto.c                                            */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t bStatus;
    uint8_t bwPollTimeout[3];
    uint8_t bState;
    uint8_t iString;
} dfu_status_t;

int dfu_get_status(libusb_device_handle *dev, dfu_status_t *status)
{
    (void)dev;
    if (status) memset(status, 0, sizeof(*status));
    return 0;
}

int dfu_clr_status(libusb_device_handle *dev)
{ (void)dev; return 0; }

int dfu_get_state(libusb_device_handle *dev, uint8_t *state)
{ (void)dev; if (state) *state = 0x02; return 0; }

int dfu_dnload(libusb_device_handle *dev, uint16_t block_num,
               const void *data, size_t len)
{ (void)dev; (void)block_num; (void)data; (void)len; return 0; }

int dfu_upload(libusb_device_handle *dev, uint16_t block_num,
               void *buf, size_t len, size_t *actual)
{
    (void)dev; (void)block_num; (void)buf; (void)len;
    if (actual) *actual = 0;
    return 0;
}

int dfu_abort(libusb_device_handle *dev)
{ (void)dev; return 0; }

int dfu_send_data(libusb_device_handle *dev, const void *data, size_t len)
{ (void)dev; (void)data; (void)len; return 0; }

int dfu_reset_to_idle(libusb_device_handle *dev)
{ (void)dev; return 0; }

/* ------------------------------------------------------------------ */
/* Phase 2/3 exploit/boot/dfu/ssh stubs for mock build                */
/* ------------------------------------------------------------------ */

int dfu_check_udev_rules(char *msg, size_t n) { (void)msg; (void)n; return 0; }
int dfu_host_prepare(void) { mock_log_append("dfu_host_prepare"); return 0; }
int dfu_host_restore(void) { return 0; }
int dfu_wait_for_mode(irecv_client_t *client, uint64_t ecid, int timeout_s) { (void)client; (void)ecid; (void)timeout_s; mock_log_append("dfu_wait_for_mode"); return 0; }
int dfu_open_exclusive(irecv_client_t *client, uint64_t ecid) { (void)client; (void)ecid; mock_log_append("dfu_open_exclusive"); return 0; }
int exploit_run(irecv_client_t client, const struct chip_db_entry *chip, enum c8_backend backend, struct c8_result *out) { (void)client; (void)chip; (void)backend; mock_log_append("exploit_run"); if (out) memset(out, 0, sizeof(*out)); return 0; }
int boot_send_ibss(const char *p) { mock_log_append("boot_send_ibss %s", p ? p : ""); return 0; }
int boot_reconnect_recovery(int timeout_s) { (void)timeout_s; mock_log_append("boot_reconnect_recovery"); return 0; }
int boot_send_ibec(const char *p) { mock_log_append("boot_send_ibec %s", p ? p : ""); return 0; }
int boot_send_payloads(const char *dt, const char *tc, const char *rd) { (void)dt; (void)tc; (void)rd; mock_log_append("boot_send_payloads"); return 0; }
int boot_start(void) { mock_log_append("boot_start"); return 0; }
const char *libssh2_hostkey_hash(void *session, int hash_type) {
    (void)session; (void)hash_type;
    static const char dummy[32] = {0};
    return dummy;
}
int path_a_replace_mobileactivationd(void *dev) { (void)dev; return -1; }

int ipsw_extract(const char *ipsw_path, const char *work_dir, char *out_dir, size_t n)
{
    mock_log_append("ipsw_extract %s", ipsw_path ? ipsw_path : "(null)");
    if (out_dir && n > 0) snprintf(out_dir, n, "%s/ipsw", work_dir ? work_dir : "/tmp");
    return 0;
}

int ipsw_components(const char *ipsw_dir, const char *work_dir, void *id)
{
    mock_log_append("ipsw_components");
    (void)ipsw_dir; (void)work_dir; (void)id;
    return 0;
}
