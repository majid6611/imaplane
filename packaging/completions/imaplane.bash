# bash completion for imaplane
_imaplane() {
    local cur prev cmd i
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    local cmds="inspect migrate verify resolve recover skip unskip status help"
    cmd=""
    for ((i = 1; i < COMP_CWORD; i++)); do
        case "${COMP_WORDS[i]}" in
            inspect|migrate|verify|resolve|recover|skip|unskip|status|help) cmd="${COMP_WORDS[i]}"; break ;;
        esac
    done
    case "$prev" in
        --config|--state|--diagnostics-file) COMPREPLY=($(compgen -f -- "$cur")); return ;;
        --verify-history) COMPREPLY=($(compgen -W "existence metadata full" -- "$cur")); return ;;
    esac
    local opts="--diagnostics-file --help --version"
    case "$cmd" in
        "") COMPREPLY=($(compgen -W "$cmds $opts" -- "$cur")); return ;;
        inspect) opts="--config --diagnostics-file --help" ;;
        migrate) opts="--config --dry-run --incremental --verify-history --add-new-folders --json --diagnostics-file --help" ;;
        verify) opts="--config --json --diagnostics-file --help" ;;
        status) opts="--state --json --diagnostics-file --help" ;;
        recover) opts="--config --folder --uid --json --diagnostics-file --help" ;;
        resolve) opts="--config --folder --uid --destination-uid --json --diagnostics-file --help" ;;
        skip|unskip) opts="--config --folder --uid --reason --json --diagnostics-file --help" ;;
        help) COMPREPLY=($(compgen -W "$cmds" -- "$cur")); return ;;
    esac
    COMPREPLY=($(compgen -W "$opts" -- "$cur"))
}
complete -F _imaplane imaplane
