#!/bin/bash
# File Unlocker | Melding Software | macOS Bash 3.2
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
unset CDPATH
umask 077
[[ $(uname -s) == Darwin && $EUID != 0 ]] || { echo 'Use File Unlocker as the signed-in Mac user without sudo.'; exit 1; }
ask(){ printf '%s' "$1"; IFS= read -r reply || exit 0; }
yes(){
    printf '%s [Y/N]  ' "$1"
    while IFS= read -rsn1 k; do
        case "$k" in y|Y) echo Y; return 0;; n|N) echo N; return 1;; esac
    done
    exit 0
}
browse(){
    osascript -l JavaScript <<'JXA'
ObjC.import('AppKit')
function run(){
    var app=$.NSApplication.sharedApplication
    app.setActivationPolicy($.NSApplicationActivationPolicyAccessory)
    var panel=$.NSOpenPanel.openPanel
    panel.title='File Unlocker'
    panel.prompt='Inspect'
    panel.canChooseFiles=true
    panel.canChooseDirectories=true
    panel.resolvesAliases=false
    panel.allowsMultipleSelection=false
    app.activateIgnoringOtherApps(true)
    if (panel.runModal !== 1) return ''
    var path=ObjC.unwrap(panel.URL.path)
    if (/[\x00-\x1f\x7f]/.test(path)) throw Error('Unsupported control character in path')
    return path
}
JXA
}
trash_item(){
    osascript -l JavaScript - "$1" <<'JXA'
ObjC.import('Foundation')
function run(args){
    var err=Ref()
    if (!$.NSFileManager.defaultManager.trashItemAtURLResultingItemURLError($.NSURL.fileURLWithPath(args[0]),null,err))
        throw Error(err[0] ? ObjC.unwrap(err[0].localizedDescription) : 'Trash unavailable')
}
JXA
}
quit_app(){
    osascript -l JavaScript - "$1" <<'JXA'
ObjC.import('AppKit')
function run(args){
    var pid=Number(args[0])
    var app=$.NSRunningApplication.runningApplicationWithProcessIdentifier(pid)
    if (!app || app.isTerminated || app.processIdentifier !== pid || app.activationPolicy !== 0)
        throw Error('Only regular desktop apps can be asked to quit.')
    var id=ObjC.unwrap(app.bundleIdentifier)
    if (!id || /^(com\.apple\.(finder|Terminal|loginwindow|SystemUIServer)|com\.googlecode\.iterm2)$/i.test(id))
        throw Error('Quit this app manually if appropriate.')
    var host=Application.currentApplication()
    host.includeStandardAdditions=true
    host.displayDialog('Ask '+ObjC.unwrap(app.localizedName)+' ('+pid+') to quit? Save work in all its windows first.',
        {withTitle:'File Unlocker',buttons:['Cancel','Request Quit'],defaultButton:'Cancel',cancelButton:'Cancel'})
    if (app.isTerminated || !app.terminate) throw Error('App did not accept the quit request.')
}
JXA
}
canonical(){
    local parent base
    [[ $1 == /* && $1 != *[[:cntrl:]]* ]] || return 1
    base=${1##*/}
    [[ -n "$base" && "$base" != . && "$base" != .. ]] || return 1
    parent=${1%/*}
    parent=$(cd -P -- "${parent:-/}" && printf '%s.' "$PWD") || return 1
    parent=${parent%.}
    target="${parent%/}/$base"
    [[ ! -L "$target" && ( -f "$target" || -d "$target" ) ]]
}
snapshot(){
    [[ ! -L "$target" && ( -f "$target" || -d "$target" ) ]] || return 1
    stat -f '%d:%i:%u:%Uf:%Sp' "$target"
}
unchanged(){
    local now
    now=$(snapshot) && [[ "$now" == "$before" ]] && return 0
    echo 'The selected item changed. No action taken. Select it again.'
    return 1
}
scope(){
    local d
    [[ "$owner" == "$EUID" ]] || return 1
    case "$target" in
        "$personal"/*) ;;
        /Volumes/*/*) ;;
        *) return 1 ;;
    esac
    [[ -d "$target" && "$PWD/" == "$target/"* ]] && return 1
    for d in "$personal" "$personal"/{Documents,Downloads,Desktop,Music,Movies,Pictures,Library,Public,Applications,.Trash} /Volumes/*; do
        [[ "$target" -ef "$d" ]] && return 1
    done
    case "$target" in /Volumes/*/System/*|/Volumes/*/Library/*|/Volumes/*/Backups.backupdb/*|/Volumes/*/System|/Volumes/*/Library|/Volumes/*/Users|/Volumes/*/Applications|/Volumes/*/Backups.backupdb|*/.Trash/*|*/.Trashes/*) return 1;; esac
    return 0
}
processes(){
    local rows line pid name
    pids=' '
    if ! command -v lsof >/dev/null; then echo 'Open-item check unavailable.'; return; fi
    rows=$(lsof -nP -Fpc -- "$target" 2>/dev/null)
    while IFS= read -r line; do
        case "$line" in
            p*) pid=${line#p} ;;
            c*) name=${line#c}
                if [[ "$pid" =~ ^[1-9][0-9]*$ ]]; then
                    printf '  PID %-7s %q\n' "$pid" "$name"
                    pids="$pids$pid "
                fi ;;
        esac
    done <<< "$rows"
    [[ "$pids" != ' ' ]] || echo '  No visible matches. Access may be limited.'
}
request_quit(){
    ask 'PID from the list (Return cancels)  '
    local pid="$reply" uid
    [[ -n "$pid" ]] || return
    [[ "$pid" =~ ^[1-9][0-9]{0,8}$ && "$pids" == *" $pid "* ]] || { echo 'Select a listed PID.'; return; }
    uid=$(ps -p "$pid" -o uid= | tr -d ' ')
    [[ "$uid" == "$EUID" ]] && unchanged && lsof -nP -t -- "$target" 2>/dev/null | grep -Fxq "$pid" ||
        { echo 'This process is unavailable or no longer has the item open.'; return; }
    quit_app "$pid" && echo 'Quit requested. Respond to any save prompts and refresh the list.'
}
inspect(){
    local before dev inode owner flags mode locked writable allowed pids pinned=""
    while :; do
        before=$(snapshot) || { echo 'Item unavailable.'; return; }
        IFS=: read -r dev inode owner flags mode <<< "$before"
        [[ "$flags" =~ ^[0-9]+$ && "$owner" =~ ^[0-9]+$ && -n "$mode" ]] || { echo 'Could not read flags.'; return; }
        if [[ -n "$pinned" && "$pinned" != "$dev:$inode" ]]; then echo 'Item replaced. Select it again.'; return; fi
        pinned="$dev:$inode"
        locked=No; writable=No; allowed=0
        (( flags & 2 )) && locked=Yes
        [[ -w "$target" ]] && writable=Yes
        scope && allowed=1
        printf '\nItem  %q\nOwner  %s   Mode  %s   Finder lock  %s   Writable  %s\n' "$target" "$owner" "$mode" "$locked" "$writable"
        ls -ldeO "$target" 2>/dev/null
        echo 'Processes with this item open (nonrecursive)'
        processes
        if (( allowed )); then
            echo '1  Clear Finder lock    2  Add owner write permission    3  Move to Trash'
        else
            echo 'Inspection only. Changes require an eligible item you own in your home folder or on a mounted volume.'
        fi
        echo '4  Request app quit     R  Refresh     B  Choose another item     0  Exit'
        ask 'Action  '
        case "$reply" in
            0) exit 0 ;;
            b|B|'') return ;;
            r|R) continue ;;
            4) request_quit; continue ;;
            1|2|3) (( allowed )) || { echo 'Inspection only.'; continue; } ;;
            *) echo 'Invalid option.'; continue ;;
        esac
        case "$reply" in
            1)
                [[ $locked == Yes ]] || { echo 'No user immutable flag is set.'; continue; }
                yes 'Clear the Finder lock on this item only?' || continue
                unchanged || return
                chflags -h nouchg "$target" || echo 'Could not clear the lock. Check volume and system restrictions.'
                ;;
            2)
                [[ ${mode:2:1} != w ]] || { echo 'The owner write bit is already set. Review flags, ACLs and volume access.'; continue; }
                yes 'Add write permission for the owner only?' || continue
                unchanged || return
                chmod -h u+w "$target" || echo 'Permission change failed.'
                ;;
            3)
                [[ $locked == No ]] || { echo 'Clear the Finder lock first.'; continue; }
                if [[ -d "$target" ]]; then echo 'Moving this folder includes all of its contents.'; fi
                ask 'Type TRASH to move the displayed item to Trash (Return cancels)  '
                [[ "$reply" == TRASH ]] || continue
                unchanged || return
                if trash_item "$target"; then echo 'Moved to Trash.'; return; fi
                echo 'Trash operation failed. No permanent deletion attempted.'
                ;;
        esac
    done
}
personal=$(cd -P -- "$HOME" && pwd) || exit 1
printf '\033[1;31mFile Unlocker\033[0m\n'
echo 'Opening an item does not necessarily lock it. Save work before asking any app to quit.'
input=${1:-}
while :; do
    if [[ -z "$input" ]]; then
        ask 'Return to browse, paste an unquoted full path, or type 0 to exit  '
        case "$reply" in
            0) exit 0 ;;
            '') input=$(browse) || { echo 'Picker unavailable. Paste a full path instead.'; continue; }
                [[ -n "$input" ]] || exit 0 ;;
            *) input="$reply" ;;
        esac
    fi
    input=${input%/}
    if canonical "$input"; then inspect
    else echo 'Choose an accessible file or folder directly. Links and special files are excluded.'; fi
    input=''
done
