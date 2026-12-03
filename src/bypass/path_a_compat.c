#include "bypass/path_a_compat.h"
#include "device/chip_db.h"
#include "exploit/boot.h"
#include "exploit/dfu_proto.h"
#include "exploit/exploit_backend.h"
#include "trust/bootargs.h"
#include "util/exitcodes.h"
#include "util/log.h"

#include <stdlib.h>
#include <string.h>

int path_a_jailbreak(const struct device_info *di)
{
    const struct chip_db_entry *chip = chip_db_lookup(di->cpid, di->bdid);
    if (!chip) return EX_PREFLIGHT;

    dfu_host_prepare();
    irecv_client_t cli = NULL;
    if (dfu_wait_for_mode(&cli, di->ecid, 5) != 0) { dfu_host_restore(); return EX_DEVICE; }

    struct c8_result cr;
    int rc = exploit_run(cli, chip, C8_BACKEND_AUTO, &cr) == 0 ? EX_OK : EX_EXPLOIT;
    irecv_close(cli);
    dfu_host_restore();
    return rc;
}

int path_a_load_ramdisk(const struct device_info *di, const char *work)
{
    irecv_client_t cli = NULL;
    if (dfu_open_exclusive(&cli, di->ecid) != 0) return EX_DEVICE;

    struct boot_opts bo = { .verbose = 1, .amfi_off = 1, .rd = "rd=md0" };
    int rc = EX_OK;
    if (bootargs_apply(cli, &bo) != 0
        || boot_send_ibss(cli, work) != 0
        || boot_reconnect_recovery(&cli, di->ecid, 5) != 0
        || boot_send_ibec(cli, work) != 0
        || boot_send_payloads(cli, work) != 0
        || boot_start(cli) != 0)
        rc = EX_BOOT;

    if (cli) irecv_close(cli);
    return rc;
}
