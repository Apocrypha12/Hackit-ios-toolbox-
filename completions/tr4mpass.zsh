#compdef tr4mpass
_tr4mpass() {
  local -a cmds
  cmds=(preflight bypass rollback verify-activation patch-apply patch-gen
        patch-list devices health setup report config)
  _arguments -C \
    '1:command:->cmd' \
    '--json[emit json]' '--reveal[no redaction]' '--dry-run[verify only]' \
    '--verbose[debug]' '--yes[no prompts]' \
    '--udid[device]:udid:($(idevice_id -l 2>/dev/null))' \
    '--build[build]:build:($(ls patches/*.plist(N:t:r)))'
  case $state in
    cmd) _describe 'command' cmds ;;
  esac
}
_tr4mpass "$@"
