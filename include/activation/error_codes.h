#ifndef ACTIVATION_ERROR_CODES_H
#define ACTIVATION_ERROR_CODES_H

enum act_cause {
    ACT_CAUSE_UNKNOWN = 0,
    ACT_CAUSE_BYTE_FIDELITY,   /* response re-serialised, daemon rejects */
    ACT_CAUSE_NONCE_STALE,     /* nonce reused / expired */
    ACT_CAUSE_NONCE_MISMATCH,  /* ActivationRandomness != daemon nonce */
    ACT_CAUSE_DRM_LOCKED,      /* FairPlay session never established */
    ACT_CAUSE_CMD_REMOVED,     /* command gone on this build */
    ACT_CAUSE_DEVICE_INELIGIBLE,
    ACT_CAUSE_SERVER,
};

enum act_cause act_classify(const char *error_key, const char *message_key, int code);
const char    *act_cause_next_step(enum act_cause c);

#endif
