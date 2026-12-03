# mobileactivationd command matrix

Every command name probed, per build. `works` / `unknown command` / `rejected`.
Source of truth for `hackit-ticket` and the error taxonomy. Regenerate with
`tests/probe_commands.py`; do not hand-edit results.

| Command | 26.1 | 26.2 | 26.3 | Notes |
|---|---|---|---|---|
| GetActivationStateRequest        | works | works | works | returns `Unactivated` |
| CreateTunnel1SessionInfoRequest  | works | works | works | CollectionBlob + HandshakeRequestMessage |
| CreateTunnel1FactoryActivationInfoRequest | works | **removed** | **removed** | factory path |
| CreateFactoryActivationInfoRequest | works | **removed** | **removed** | factory path |
| HandleFactoryActivationInfoRequest | works | **removed** | **removed** | factory path |
| FactoryActivateRequest           | works | **removed** | **removed** | factory path |
| CreateActivationInfoRequest      | works | fails | fails | DRM session locked |
| HandleActivationInfoRequest      | works | rejected | rejected | `-1` invalid nonce |
| HandleActivationInfoWithSessionRequest | works | rejected | rejected | `-1` invalid nonce |
| DeactivateRequest                | works | works | works | returns `{}` when unactivated |

Correction: an earlier revision listed `DeactivateRequest` as both removed and
present. It is present on all three builds.
