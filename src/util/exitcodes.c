#include "util/exitcodes.h"

const char *exit_name(int code)
{
    switch (code) {
    case EX_OK:          return "ok";
    case EX_USAGE:       return "usage";
    case EX_PREFLIGHT:   return "preflight";
    case EX_DEVICE:      return "device";
    case EX_EXPLOIT:     return "exploit";
    case EX_TSS:         return "tss";
    case EX_BOOT:        return "boot";
    case EX_SSH:         return "ssh";
    case EX_PATCH:       return "patch";
    case EX_RECORD:      return "record";
    case EX_INTERRUPTED: return "interrupted";
    case EX_INTERNAL:    return "internal";
    }
    return "unknown";
}
