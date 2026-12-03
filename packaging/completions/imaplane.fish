# fish completion for imaplane
complete -c imaplane -f
complete -c imaplane -l diagnostics-file -r -d 'Sanitized protocol diagnostics file'
complete -c imaplane -n __fish_use_subcommand -a inspect -d 'Discover selectable folders (no writes)'
complete -c imaplane -n __fish_use_subcommand -a migrate -d 'Copy folders, or safely resume a job'
complete -c imaplane -n __fish_use_subcommand -a verify -d 'Re-read destination against the journal'
complete -c imaplane -n __fish_use_subcommand -a resolve -d 'Attribute an uncertain transfer'
complete -c imaplane -n __fish_use_subcommand -a recover -d 'Return an unsent transfer to planned'
complete -c imaplane -n __fish_use_subcommand -a skip -d 'Record a decision not to migrate a message'
complete -c imaplane -n __fish_use_subcommand -a unskip -d 'Reverse an operator skip'
complete -c imaplane -n __fish_use_subcommand -a status -d 'Inspect journal evidence (no connection)'
for c in inspect migrate verify resolve recover skip unskip
    complete -c imaplane -n "__fish_seen_subcommand_from $c" -l config -r -F -d 'Configuration file'
end
complete -c imaplane -n '__fish_seen_subcommand_from status' -l state -r -F -d 'Journal file'
complete -c imaplane -n '__fish_seen_subcommand_from migrate' -l dry-run
complete -c imaplane -n '__fish_seen_subcommand_from migrate' -l incremental
complete -c imaplane -n '__fish_seen_subcommand_from migrate' -l verify-history -x -a 'existence metadata full'
complete -c imaplane -n '__fish_seen_subcommand_from migrate' -l add-new-folders
for c in migrate verify status recover resolve skip unskip
    complete -c imaplane -n "__fish_seen_subcommand_from $c" -l json
end
for c in recover resolve skip unskip
    complete -c imaplane -n "__fish_seen_subcommand_from $c" -l folder -r
    complete -c imaplane -n "__fish_seen_subcommand_from $c" -l uid -r
end
complete -c imaplane -n '__fish_seen_subcommand_from resolve' -l destination-uid -r
complete -c imaplane -n '__fish_seen_subcommand_from skip unskip' -l reason -r
