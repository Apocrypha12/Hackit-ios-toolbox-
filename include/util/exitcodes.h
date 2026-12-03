#ifndef EXITCODES_H
#define EXITCODES_H

/* Stable codes. Scripts and the GUI branch on these instead of parsing text. */
enum hackit_exit {
    EX_OK          = 0,
    EX_USAGE       = 2,
    EX_PREFLIGHT   = 3,   /* device ineligible; erase or wrong payload */
    EX_DEVICE      = 4,   /* unreachable, wrong mode, USB arbitration */
    EX_EXPLOIT     = 5,   /* leak/checkm8 failure */
    EX_TSS         = 6,   /* signing refused */
    EX_BOOT        = 7,   /* image send or bootx failure */
    EX_SSH         = 8,   /* ramdisk never came up */
    EX_PATCH       = 9,   /* table missing, verify mismatch */
    EX_RECORD      = 10,  /* record invalid or unwritable */
    EX_INTERRUPTED = 11,
    EX_INTERNAL    = 12,
};

const char *exit_name(int code);

#endif
