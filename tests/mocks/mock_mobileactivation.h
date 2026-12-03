#ifndef MOCK_MOBILEACTIVATION_H
#define MOCK_MOBILEACTIVATION_H

#include <libimobiledevice/libimobiledevice.h>
#include <libimobiledevice/lockdown.h>
#include <libimobiledevice/mobileactivation.h>   /* real typedefs */

/* Function-level mocks only. Defining mobileactivation_client_t here is what
 * collided with /usr/local/include. */
typedef struct { int state; } mock_mac_client;

mobileactivation_error_t mock_mac_state(plist_t *out);

#endif
