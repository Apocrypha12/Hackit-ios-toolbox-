# Activation error taxonomy

`-1` is `MOBILEACTIVATION_E_INVALID_ARG` at the API layer; the daemon's message
text is what discriminates. Classify with `act_classify()` before acting.

| Signal | Cause | Next step |
|---|---|---|
| `DEVICE_INFO_XML_MISSING` / `ALEndPointError` | byte fidelity — response re-serialised | hexdiff captured vs re-emitted bytes |
| `Invalid input` after a 200 from drmHandshake | FairPlay session never established | verify the response parses to the same dict Apple sent |
| `Invalid activation nonce` | nonce mismatch or stale | echo the nonce from HandshakeRequestMessage; one attempt per session |
| `Received unknown command` | command removed from this build | consult the command matrix |
| `not eligible` | server-side refusal | record must be re-signed for this MEID |

Diagnostic capture: `idevicesyslog -m mobileactivationd`, one session, no retries.
