#!/bin/bash
# Main Threat | Melding Software | macOS Bash 3.2
set -u
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin
die(){ printf '%s\n' "$*" >&2; exit 1; }
[[ "$(uname -s)" == Darwin && $EUID -ne 0 ]] || die 'Run Main Threat as the signed-in Mac user without sudo.'
dir=$(cd -P -- "$(dirname "$0")" && pwd) || exit 1
maint="$dir/Maintenance.sh"
inspect="$dir/Threat_Inspection.sh"
for script in "$maint" "$inspect"; do
    [[ -f "$script" && ! -L "$script" && -r "$script" ]] &&
        grep -q '^# Main Threat integration 1$' "$script" &&
        /bin/bash -n "$script" || die 'Missing or incompatible companion script. Select Update MeldingSoftware and reopen the menu.'
done
desktop="$HOME/Desktop"
[[ -d "$desktop" && -w "$desktop" ]] || die 'Main Threat needs access to your Desktop to save both reports.'
token="$(date +%Y%m%d-%H%M%S)-$$"
first="$desktop/Maintenance_Report_$token.html"
second="$desktop/Threat Inspection $token.html"
printf '\033[1;31mMain Threat\033[0m\n\n'
cat <<'NOTICE'
Save your work and connect power before starting.
1  Maintenance may quit browsers, install updates, Homebrew and mas,
   clear user caches and old system logs, and thin local Time Machine snapshots.
2  Threat Inspection checks the resulting system, including recent items
   from the last 30 days. It does not remove findings.

Administrator access is required. Both HTML reports open at the end.
NOTICE
printf '\nStart Main Threat? [Y/N]  '
while :; do
    IFS= read -rsn1 key || exit 0
    case "$key" in
        y|Y) printf 'Y\n\n'; break ;;
        n|N) printf 'N\n'; exit 0 ;;
    esac
done
trap 'printf "\nCancelled. Completed reports remain on the Desktop.\n"; exit 130' INT TERM HUP
complete(){
    [[ -f "$1" && ! -L "$1" && -s "$1" ]] && tail -n 3 "$1" | grep -qi '</html>'
}
show(){
    printf 'Report  %s\n' "$1"
    /usr/bin/open "$1" || printf 'Open this report manually from the Desktop.\n'
}
printf '[1/2] Maintenance\n'
/bin/bash "$maint" --main-threat "$token" || die 'Maintenance stopped. Threat Inspection was not started.'
complete "$first" || die 'Maintenance report missing or incomplete. Threat Inspection was not started.'
printf '\n[2/2] Threat Inspection\n'
if ! /bin/bash "$inspect" --main-threat "$token" || ! complete "$second"; then
    show "$first"
    die 'Threat Inspection did not finish with a complete report. Only Maintenance results are available.'
fi
printf '\nMain Threat finished. Review both reports for task errors and findings.\n'
show "$first"
show "$second"
printf 'Restart when convenient if macOS requests it.\n'
exit 0
