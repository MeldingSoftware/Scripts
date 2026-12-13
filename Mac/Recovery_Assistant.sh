#!/bin/bash
# Recovery Assistant | Melding Software | compatible with Bash 3.2
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
unset CDPATH
umask 077
[[ $(uname -s) == Darwin ]] || { echo 'Recovery Assistant requires macOS or macOS Recovery.'; exit 1; }
[[ -t 0 ]] || exec </dev/tty || exit 1
has(){ command -v "$1" >/dev/null 2>&1; }
need(){ has "$1" || { printf '%s is unavailable in this environment.\n' "$1"; return 1; }; }
ask(){ printf '%s' "$1"; IFS= read -r reply || exit 0; }
yes(){
    printf '%s [Y/N]  ' "$1"
    while IFS= read -rsn1 k; do
        case "$k" in y|Y) echo Y; return 0;; n|N) echo N; return 1;; esac
    done
    exit 0
}
model(){
    local m
    m=$(sysctl -n hw.model 2>/dev/null)
    echo "Model  ${m:-Unavailable}"
}
system_info(){
    local chip ram
    model
    chip=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || uname -m)
    ram=$(sysctl -n hw.memsize 2>/dev/null)
    printf 'Processor  %s\n' "$chip"
    if [[ $ram =~ ^[0-9]+$ ]]; then echo "Memory  $((ram/1073741824)) GiB"; fi
    if has sw_vers; then echo "Running environment  $(sw_vers -productVersion)"; fi
    if [[ $1 == screen ]] && has ioreg; then
        ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/"IOPlatformSerialNumber"/{print "Serial  "$4}'
    fi
}
profiles(){
    local p count=0
    for p in /Users/* /Volumes/*/Users/*; do
        [[ -d "$p" && ! -L "$p" && ${p##*/} != Shared ]] || continue
        printf '  %q' "$p"
        [[ -r "$p" && -x "$p" ]] || printf '   (access limited)'
        echo; count=$((count+1))
    done
    (( count )) || echo 'No visible home folders. Check for locked or unmounted data volumes.'
}
disk_list(){
    need diskutil || return 1
    diskutil list || { echo 'Unable to enumerate disks.'; return 1; }
}
health(){
    local id line found=0
    need diskutil || return 1
    for id in $(diskutil list physical 2>/dev/null | awk '/^\/dev\/disk[0-9]+ /{print $1}'); do
        [[ "$id" =~ ^/dev/disk[0-9]+$ ]] || continue
        found=1
        line=$(diskutil info "$id" | awk -F ': *' '/SMART Status/{print $2;exit}')
        printf '%s  SMART  %s\n' "$id" "${line:-Unavailable}"
    done
    (( found )) || echo 'No physical disk status available.'
    echo 'Missing SMART data is inconclusive. If a drive is failing, avoid further scans and repairs.'
}
network(){
    if has route && route -n get default >/dev/null 2>&1; then
        echo 'Default route present.'
    else echo 'Default route unavailable or unknown.'; fi
    if has curl; then
        if curl -q -fsS --connect-timeout 4 --max-time 8 -o /dev/null https://support.apple.com/ 2>/dev/null; then
            echo 'Apple Support reachable over HTTPS.'
        else echo 'Apple HTTPS test failed. Check Wi-Fi, DNS, captive portal and the system clock.'; fi
    else echo 'HTTPS test unavailable.'; fi
}
startup(){
    local p f n=0
    for p in / /Volumes/*; do
        [[ -d "$p" && ! -L "$p" ]] || continue
        f="${p%/}/System/Library/CoreServices/SystemVersion.plist"
        if [[ -f "$f" ]]; then
            printf 'System metadata  %q\n' "$p"; n=$((n+1))
        fi
        if [[ -d "${p%/}/Users" ]]; then printf 'Users folder  %q\n' "$p"; fi
        df -Pk "$p" 2>/dev/null | awk 'NR==2 {printf "  %s   %.1f GiB free   %s used\n",$1,$4/1048576,$5; if ($4<5242880) print "  Low space (under 5 GiB). Copy important files first."}'
    done
    (( n )) || echo 'No accessible system version file. Check mounts and APFS roles.'
    echo 'The root volume may be Recovery itself. File presence does not prove a Mac will boot.'
}
overview(){
    printf '\nDisk layout\n'
    disk_list
    if has diskutil; then
        printf '\nAPFS roles and encryption\n'
        diskutil apfs list 2>/dev/null | awk '/APFS Volume Disk|FileVault:|Mount Point:|Encryption:/{print; n++} END{if(!n) print "No APFS details available. Check disk layout before drawing conclusions."}'
    fi
    health
    startup
    printf '\nVisible user folders\n'
    profiles
    printf '\nConnectivity · testing support.apple.com\n'
    network
    echo 'Locked APFS volume? Use 4. Unmounted source? Use 3. Copy important data with 5 before repairs.'
}
field(){ printf '%s\n' "$1" | awk -F ': *' -v k="$2" '{sub(/^ +/,"",$1); if ($1==k){print $2;exit}}'; }
select_volume(){
    disk_list || return 1
    ask 'Volume identifier, such as disk3s1 (Return cancels)  '
    [[ -n "$reply" ]] || return 1
    [[ "$reply" =~ ^disk[0-9]+s[0-9]+$ ]] || { echo 'Select a volume, not a whole disk.'; return 1; }
    id=$reply
    details=$(diskutil info "$id") || return 1
    [[ $(field "$details" 'Device Identifier') == "$id" ]] || { echo 'Cannot validate device.'; return 1; }
    printf '%s\n' "$details"
}
mount_volume(){
    select_volume || return
    [[ $(field "$details" Mounted) != Yes ]] || { echo 'Already mounted. Check the path above.'; return; }
    if [[ $1 == unlock ]]; then
        yes "Unlock $id using the macOS APFS prompt and mount read-only?" || return
        diskutil apfs unlockVolume "$id" -nomount || { echo 'Unlock failed. Try Disk Utility with an authorized credential.'; return; }
        diskutil mount readOnly "$id"
    else
        ask '1  Read-only source    2  Writable destination    Return cancels  '
        case "$reply" in
            1) diskutil mount readOnly "$id" ;;
            2) yes "Allow writes on $id?" && diskutil mount "$id" ;;
        esac
    fi
}
repair(){
    local uuid fs now
    select_volume || return
    ask '1  Verify only    2  Repair an unmounted volume    Return cancels  '
    case "$reply" in
        1) diskutil verifyVolume "$id"; return ;;
        2) ;;
        *) return ;;
    esac
    uuid=$(field "$details" 'Volume UUID')
    fs=$(field "$details" 'Type (Bundle)')
    if [[ $(field "$details" Mounted) != No || ! "$uuid" =~ ^[a-fA-F0-9-]{36}$ ||
          ( "$fs" != apfs && "$fs" != hfs ) ]]; then
        echo 'Repair requires an unmounted APFS or HFS volume with a known UUID. Use Disk Utility for other cases.'
        return
    fi
    echo 'Repair changes file system structures and can cause data loss. Back up first. Stop if the disk is failing.'
    ask "Type REPAIR $id to confirm  "
    [[ "$reply" == "REPAIR $id" ]] || { echo 'Cancelled.'; return; }
    now=$(diskutil info "$id") || return
    [[ $(field "$now" 'Device Identifier') == "$id" && $(field "$now" 'Volume UUID') == "$uuid" &&
       $(field "$now" Mounted) == No && $(field "$now" 'Type (Bundle)') == "$fs" ]] ||
       { echo 'Volume changed. Repair cancelled.'; return; }
    diskutil repairVolume "$id" || echo 'Repair failed. Check Disk Utility before proceeding.'
}
storage(){
    local p
    need du && need sort && need head || return
    ask 'Absolute folder path to analyze (Return cancels)  '
    [[ "$reply" == /* && -d "$reply" && ! -L "$reply" ]] || return
    echo 'Largest immediate files and folders, in KiB. Protected items can make totals incomplete.'
    for p in "${reply%/}"/* "${reply%/}"/.[!.]* "${reply%/}"/..?*; do
        [[ -e "$p" && ! -L "$p" ]] && du -skx "$p"
    done | sort -rn | head -20
}
compat(){
    model
    if has softwareupdate; then
        echo 'Full installers currently offered for this Mac (not a complete compatibility history)'
        softwareupdate --list-full-installers && return
    fi
    echo 'Installer catalog unavailable. Check the model against Apple’s compatibility pages from another Mac.'
    echo 'https://support.apple.com/102662'
}
report(){
    local path file
    need mktemp && need diskutil && need mv || return
    echo 'The report includes disk labels, UUIDs, mount paths and profile names. Store it privately.'
    ask 'Mounted destination, such as /Volumes/Client_Data (Return cancels)  '
    [[ -n "$reply" ]] || return
    path=${reply%/}
    [[ "$path" =~ ^/Volumes/[^/]+$ && -d "$path" && ! -L "$path" && -w "$path" &&
       "$path" != /Volumes/. && "$path" != /Volumes/.. ]] || { echo 'Choose a writable mounted volume.'; return; }
    local details
    details=$(diskutil info "$path") || return
    [[ $(field "$details" 'Mount Point') == "$path" ]] || { echo 'Mount point could not be confirmed.'; return; }
    yes "Write a fresh diagnostic snapshot to $path?" || return
    file=$(mktemp "$path/Recovery-Assistant-XXXXXXXX") || return
    { printf 'Recovery Assistant   %s\n' "$(date)"; system_info report; overview; printf '\nEnd of assessment\n'; } > "$file" 2>&1 || { echo 'Report could not be completed.'; return; }
    if [[ -s "$file" ]] && mv -n "$file" "$file.txt" && [[ ! -e "$file" ]]; then
        printf 'Saved  %q\n' "$file.txt"
    else echo "Check report output at $file"; fi
}
# Run the bundled transfer code in a subshell so cancellation and cleanup stay local.
transfer_files() (
# Melding Software - Data Transfer. Compatible with Bash 3.2.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
unset CDPATH
set +u
umask 077
fail(){ printf '\n%s\n' "$*" >&2; exit 1; }
ask(){ printf '%s' "$1"; IFS= read -r answer || exit 0; }
key(){
    printf '%s' "$1"
    while IFS= read -rsn1 answer; do
        case "$answer" in y|Y) echo Y; return 0;; n|N) echo N; return 1;; esac
    done
    exit 0
}
# Resolve aliases before testing for nested paths. Preserve trailing newlines.
resolve(){
    [ -d "$1" ] || fail "Folder unavailable. Check the path and mount status."
    resolved=$(cd -P -- "$1" && printf '%s.' "$PWD") || fail "Cannot open folder."
    resolved=${resolved%.}
}
choose(){
    local i=0 p
    for p in "${choices[@]}"; do
        i=$((i+1)); printf '  %2d  %q\n' "$i" "$p"
    done
    ask "$1 number or full path (blank cancels)  "
    case "$answer" in
        '') exit 0;;
        /*) selected=$answer;;
        *[!0-9]*|0*) fail "Enter a listed number or an absolute path.";;
        *) [ "$answer" -le "$i" ] || fail "Number out of range."
           selected=${choices[answer-1]} ;;
    esac
    resolve "$selected"
}
printf '\033[1;31mData Transfer\033[0m\n\n'
for tool in find mktemp cp cmp mv mkdir rm rmdir df tr wc date; do
    command -v "$tool" >/dev/null || fail "Required command unavailable: $tool"
done
volumes=()
for p in /Volumes/*; do
    [ -d "$p" ] && [ ! -L "$p" ] && volumes+=("$p")
done
printf 'Source  |  User profiles and mounted volumes\n'
choices=()
for p in /Users/* /Volumes/*/Users/*; do
    [ -d "$p" ] && [ ! -L "$p" ] && choices+=("$p")
done
choices+=("${volumes[@]}")
choose Source
src=$resolved
[ "$src" != / ] || fail "Choose a user profile or folder below the system root."
choices=("$src")
for p in "$src"/*; do [ -d "$p" ] && [ ! -L "$p" ] && choices+=("$p"); done
printf '\nChoose 1 for the entire folder, including hidden files.\n'
choose Folder
src=$resolved
[ "$src" != / ] || fail "Choose a specific folder."
printf '\nDestination  |  Mounted volumes or an existing folder\n'
choices=("${volumes[@]}")
choose Destination
dest=$resolved
[ -w "$dest" ] && [ "$dest" != / ] || fail "Choose a writable destination folder."
case "$dest/" in "$src/"*) fail "Destination cannot be inside the source.";; esac
root="$dest/Data Transfer - ${src##*/}"
out="$root/Files"
case "$src/" in "$root/"*) fail "Source overlaps the transfer folder.";; esac
# Also catch case-insensitive aliases and alternate mount paths.
ancestor(){
    local d=$1
    while [ -n "$d" ]; do
        [ "$d" -ef "$2" ] && return 0
        d=${d%/*}
    done
    return 1
}
ancestor "$dest" "$src" && fail "Destination overlaps the source."
[ ! -L "$root" ] && [ ! -L "$out" ] || fail "Refusing a linked destination."
ancestor "$src" "$root" && fail "Source overlaps the transfer folder."
resume=0
if [ -e "$root" ]; then
    [ -d "$root" ] && [ -d "$out" ] || fail "Destination name is already in use."
    [ -f "$root/.source" ] && [ ! -L "$root/.source" ] &&
      printf '%s' "$src" | cmp -s - "$root/.source" || fail "Different or unknown source. Choose another destination folder."
    resume=1
fi
printf '\nFrom  %q\nTo    %q\n' "$src" "$out"
df -h "$dest"
echo 'Copies regular files and folders. Links and special files are skipped.'
echo 'Existing files are compared and never replaced. Ctrl+C stops the transfer.'
verify=0
key 'Verify new files byte for byte? [Y/N]  ' && verify=1
if [ "$resume" = 1 ]; then
    key 'Resume into this transfer folder? [Y/N]  ' || exit 0
else
    key 'Start copying? [Y/N]  ' || exit 0
    mkdir "$root" && mkdir "$out" && printf '%s' "$src" > "$root/.source" || fail "Cannot create transfer folder."
fi
lock="$root/.running"
mkdir "$lock" 2>/dev/null || fail "Transfer locked. Check for another run before removing .running."
work=''
cleanup(){
    if [ -n "$work" ]; then rm -f "$work/item" "$work/list"; rmdir "$work" 2>/dev/null; fi
    rmdir "$lock" 2>/dev/null
}
trap cleanup EXIT
trap 'echo "Cancelled. Repeat the same selections to resume."; exit 130' INT TERM HUP
work=$(mktemp -d "$root/.stage.XXXXXXXX") || fail "Cannot create staging area."
log="$root/Report-$(date +%Y%m%d-%H%M%S)-$.txt"
set -C
exec 3>"$log" || fail "Cannot save report."
set +C
printf 'Data Transfer  %s\nSource  %q\nDestination  %q\nVerify new files  %s\n' "$(date)" "$src" "$out" "$verify" >&3
trap 'printf "\nCancelled\n" >&3; echo "Cancelled. Repeat the same selections to resume."; exit 130' INT TERM HUP
echo "Scanning source…"
errors=0; skipped=0; copied=0; matched=0; bytes=0; done_count=0
if ! find "$src" -xdev -mindepth 1 -print0 > "$work/list" 2>&3; then
    errors=1; echo "Scan incomplete. See report for details."
fi
set -o pipefail
total=$(tr -cd '\000' < "$work/list" | wc -c) || fail "Could not count source entries."
[ "$total" -gt 0 ] || { echo 'No accessible entries found.' >&3; fail "No accessible entries. Check permissions and $log"; }
start=$SECONDS; last=-1
issue(){ errors=$((errors+1)); printf '%s  %q\n' "$1" "$rel" >&3; }
# Reject linked parents on both sides, including links present when resuming.
safe_parents(){
    local d=$1 base=$2
    while [ "$d" != "$base" ]; do
        [ -n "$d" ] && [ -d "$d" ] && [ ! -L "$d" ] || return 1
        d=${d%/*}
    done
    [ -d "$base" ] && [ ! -L "$base" ]
}
copy_entry(){
    local size
    safe_parents "${file%/*}" "$src" && safe_parents "${target%/*}" "$out" &&
      [ ! -L "$target" ] || { issue "Unsafe or unavailable path"; return; }
    if [ -L "$file" ] || { [ ! -f "$file" ] && [ ! -d "$file" ] && [ -e "$file" ]; }; then
        skipped=$((skipped+1)); printf 'Skipped link or special file  %q\n' "$rel" >&3
    elif [ -d "$file" ]; then
        [ -d "$target" ] || mkdir "$target" 2>&3 || issue "Cannot create folder"
    elif [ ! -f "$file" ]; then
        issue "Source unavailable"
    elif [ -e "$target" ]; then
        if [ -f "$target" ] && cmp -s "$file" "$target"; then
            matched=$((matched+1))
        else
            issue "Conflict or unreadable file, kept destination"
        fi
    else
        if ! cp "$file" "$work/item" 2>&3; then
            issue "Copy failed"
        elif [ "$verify" = 1 ] && ! cmp -s "$file" "$work/item"; then
            issue "Verification failed"
        elif [ -e "$target" ] || [ -L "$target" ] || ! mv -n "$work/item" "$target" 2>&3 || [ -e "$work/item" ]; then
            issue "Could not save file"
        else
            copied=$((copied+1))
            size=$(wc -c < "$target" 2>&3)
            bytes=$((bytes+size))
            return
        fi
        rm -f "$work/item" || fail "Cannot clear staging file."
        if [ ! -w "$out" ]; then fail "Destination no longer writable."; fi
    fi
}
while IFS= read -r -d '' file; do
    rel=${file#"$src"/}; target="$out/$rel"
    copy_entry
    done_count=$((done_count+1))
    if [ "$last" != "$SECONDS" ] || [ "$done_count" = "$total" ]; then
        last=$SECONDS; elapsed=$((last-start))
        eta=$((elapsed*(total-done_count)/done_count))
        printf '\r%3d%%  %d/%d entries  %d MiB  %d MiB/s  ETA ~%02d:%02d:%02d   ' \
          "$((100*done_count/total))" "$done_count" "$total" "$((bytes/1048576))" \
          "$((bytes/1048576/(elapsed>0?elapsed:1)))" "$((eta/3600))" "$((eta/60%60))" "$((eta%60))"
    fi
done < "$work/list"
printf '\n'
summary="Copied $copied files ($bytes bytes) | Identical $matched | Skipped $skipped | Errors $errors | $((SECONDS-start)) s"
printf '\n%s\n' "$summary" >&3 || fail "Could not finish report."
printf '%s\nReport  %q\n' "$summary" "$log"
if [ "$errors" -gt 0 ]; then echo 'Transfer incomplete. Review the report before relying on this copy.'; exit 2; fi
exit 0

)
printf '\033[1;31mRecovery Assistant\033[0m\n'
system_info report
overview
while :; do
    cat <<'MENU'

Recovery Assistant
 1  System Information          8  User Profiles
 2  Disk Information            9  Storage Analyzer
 3  Mount Volume               10  APFS Inspector
 4  Unlock FileVault (APFS)    11  Startup Diagnostics
 5  Data Transfer              12  Network Diagnostics
 6  Disk Health                13  macOS Compatibility
 7  Verify or Repair Volume    14  Save Recovery Report
 0  Exit                        R  Refresh assessment

MENU
    ask 'Select an option  '
    case "$reply" in
        0) exit 0 ;;
        1) system_info screen ;;
        2) disk_list; df -h ;;
        3) mount_volume mount ;;
        4) mount_volume unlock ;;
        5) transfer_files ;;
        6) health ;;
        7) repair ;;
        8) profiles ;;
        9) storage ;;
        10) if need diskutil; then
                diskutil apfs list
                if yes 'List snapshots for a volume?'; then select_volume && diskutil apfs listSnapshots "$id"; fi
            fi ;;
        11) startup; if yes 'Verify a volume?'; then select_volume && diskutil verifyVolume "$id"; fi ;;
        12) network ;;
        13) compat ;;
        14) report ;;
        R|r) overview ;;
        *) echo 'Invalid selection.' ;;
    esac
    ask 'Press Return for the menu  '
done
