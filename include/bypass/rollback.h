#ifndef ROLLBACK_H
#define ROLLBACK_H

#include "state/state.h"

/* Real undo: re-enters the ramdisk and restores from .bak. Falls back to
 * flag-clearing if the device is not reachable, and says so. */
int rollback_run(struct dev_state *s);

#endif
