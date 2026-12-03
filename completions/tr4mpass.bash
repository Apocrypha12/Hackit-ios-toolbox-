_tr4mpass() {
    local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]}
    local cmds="preflight bypass rollback verify-activation patch-apply patch-gen patch-list devices health setup report config"
    case $prev in
        --udid) COMPREPLY=($(compgen -W "$(tr4mpass devices --json 2>/dev/null | grep -o '"tool":"[^"]*"' >/dev/null; \
                                        idevice_id -l 2>/dev/null)" -- "$cur")); return ;;
        --build) COMPREPLY=($(compgen -W "$(ls patches/*.plist 2>/dev/null | xargs -r -n1 basename | sed 's/\.plist$//')" -- "$cur")); return ;;
        --tss-url) COMPREPLY=($(compgen -W "https://gs.apple.com/TSS/controller?action=2 http://127.0.0.1:8080" -- "$cur")); return ;;
    esac
    if [ "$COMP_CWORD" -eq 1 ]; then
        COMPREPLY=($(compgen -W "$cmds" -- "$cur")); return
    fi
    COMPREPLY=($(compgen -W "--json --reveal --dry-run --verbose --yes --help" -- "$cur"))
}
complete -F _tr4mpass tr4mpass
