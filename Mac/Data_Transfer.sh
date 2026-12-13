#!/bin/bash
# Melding Software - Data Transfer. Compatible with Bash 3.2.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
unset CDPATH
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
log="$root/Report-$(date +%Y%m%d-%H%M%S)-$$.txt"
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
transfer(){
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
    transfer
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
