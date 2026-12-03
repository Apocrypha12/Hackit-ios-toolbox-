#include "test_framework.h"
#include "bypass/path_b.h"
#include "mocks/mock_control.h"
#include "util/exitcodes.h"

#include <stdio.h>
#include <stdlib.h>

static struct pb_opts make_opts(void)
{
    struct pb_opts o = {0};
    o.udid = "00008027-001C484C3A62802E";
    o.dry_run = 1;
    return o;
}

void mock_device_set_reachable(int present, int reachable);

void run_path_b_integration_tests(void)
{
    struct pb_opts o = make_opts();

    /* Device unreachable. */
    mock_reset_all();
    mock_device_set_reachable(0, 0);
    ASSERT_EQ(path_b_run(&o), EX_DEVICE);

    /* Dry run with a supplied record stops before activating. */
    mock_reset_all();
    mock_device_set_reachable(1, 1);
    o.record_path = "tests/fixtures/record.plist";
    ASSERT_EQ(path_b_run(&o), EX_OK);

    /* Signing is skipped when no key is configured. */
    unsetenv("TR4MPASS_SIGNING_KEY");
    mock_reset_all();
    ASSERT_EQ(path_b_run(&o), EX_OK);
}
