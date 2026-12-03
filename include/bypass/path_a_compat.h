#ifndef PATH_A_COMPAT_H
#define PATH_A_COMPAT_H

#include "device/device.h"

/* Pre-refactor entry points. Both are thin wrappers over the current stages so
 * old tests keep their shape; new code should call pa_run(). */
int path_a_jailbreak(const struct device_info *di);      /* dfu + exploit */
int path_a_load_ramdisk(const struct device_info *di, const char *work);

#endif
