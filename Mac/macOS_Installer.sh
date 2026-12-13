#!/bin/bash
# Melding Software | macOS Installer
# Only Apple's interactive createinstallmedia can erase a volume.
set -u
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
umask 077
fail(){ printf '\n%s\n' "$*" >&2; exit 1; }
cancel(){ echo 'Cancelled.'; exit 0; }
[[ $(uname -s) == Darwin && $EUID -ne 0 ]] || fail 'Run as the signed-in Mac user without sudo.'
case "${1:-}" in
    --dry-run) dry=1 ;;
    '') dry=0 ;;
    *) fail 'Usage: macOS_Installer.sh [--dry-run]' ;;
esac
tmp=$(mktemp -d /private/tmp/macos-installer.XXXXXXXX) || exit 1
trap 'rm -f "$tmp/list" "$tmp/disk" "$tmp/vol" "$tmp/check" "$tmp/catalog"; rmdir "$tmp"' EXIT
trap 'exit 130' INT TERM HUP
choose(){
    local n
    printf '\n%s (Return cancels)  ' "$1"
    IFS= read -r n || cancel
    [[ -n "$n" ]] || cancel
    [[ "$n" =~ ^[1-9][0-9]{0,3}$ && "$n" -le "$2" ]] || fail 'Invalid selection.'
    index=$((n-1))
}
check_app(){
    local a="$1" tool="$1/Contents/Resources/createinstallmedia"
    [[ -d "$a" && ! -L "$a" && ! -L "$a/Contents" && ! -L "$a/Contents/Resources" &&
       -f "$tool" && ! -L "$tool" && -x "$tool" ]] || return 1
    codesign --verify -R='anchor apple' "$a" && codesign --verify -R='anchor apple' "$tool"
}
printf '\033[1;31mmacOS Installer\033[0m\nCreate a bootable USB installer\n\n'
apps=()
for a in /Applications/Install\ macOS*.app; do
    [[ "$a" != *[[:cntrl:]]* && -x "$a/Contents/Resources/createinstallmedia" && ! -L "$a" ]] || continue
    apps+=("$a")
    printf '  %d  %s\n' "${#apps[@]}" "${a##*/}"
done
count=${#apps[@]}
if (( dry )); then
    echo 'Dry run · Downloads and media creation disabled.'
    (( count )) || fail 'No local installer found in Applications.'
    choose 'Select an installer' "$count"
else
    printf '  %d  Download a full installer from Apple\n' "$((count+1))"
    choose 'Select an installer' "$((count+1))"
fi
if (( index == count )); then
    echo 'Checking available versions…'
    softwareupdate --list-full-installers > "$tmp/catalog" || fail 'Could not load Apple’s catalog.'
    titles=(); versions=()
    while IFS= read -r line; do
        [[ "$line" == *'Title: macOS '*', Version: '* ]] || continue
        title=${line#*Title: }; title=${title%%,*}
        version=${line#*Version: }; version=${version%%,*}
        [[ "$version" =~ ^[0-9]+(\.[0-9]+){1,2}$ && "$title" != */* && "$title" != *[[:cntrl:]]* ]] || continue
        titles+=("$title"); versions+=("$version")
        printf '  %d  %s  %s\n' "${#versions[@]}" "$title" "$version"
    done < "$tmp/catalog"
    (( ${#versions[@]} )) || fail 'No recognized installers. Download a full installer from Apple into Applications, then run again.'
    choose 'Select a version to download' "${#versions[@]}"
    app="/Applications/Install ${titles[index]}.app"
    [[ ! -e "$app" && ! -L "$app" ]] || fail 'That installer name already exists. Choose the local copy or move it aside first.'
    softwareupdate --fetch-full-installer --full-installer-version "${versions[index]}" || fail 'Download failed.'
else
    app=${apps[index]}
fi
echo 'Checking Apple signatures…'
check_app "$app" || fail 'Could not verify the installer and createinstallmedia. Check Applications or download a fresh full installer.'
get(){ /usr/libexec/PlistBuddy -c "Print :$2" "$tmp/$1" 2>/dev/null; }
# Accept exactly one HFS data partition plus an optional EFI partition.
inspect(){
    local base="AllDisksAndPartitions:$1" part kind j dev match
    disk=$(get list "$base:DeviceIdentifier")
    [[ "$disk" =~ ^disk[0-9]+$ && $(get list "$base:Content") == GUID_partition_scheme ]] || return 1
    diskutil info -plist "/dev/$disk" > "$tmp/disk" || return 1
    [[ $(get disk DeviceIdentifier) == "$disk" && $(get disk Whole) == true &&
       $(get disk Internal) == false && $(get disk BusProtocol) == USB &&
       $(get disk Writable) == true ]] || return 1
    vol=''
    for j in 0 1 2; do
        part="$base:Partitions:$j"
        get list "$part" >/dev/null || break
        kind=$(get list "$part:Content")
        case "$kind" in
            EFI) [[ $j == 0 ]] || return 1 ;;
            Apple_HFS) [[ -z "$vol" ]] || return 1
                vol=$(get list "$part:DeviceIdentifier") ;;
            *) return 1 ;;
        esac
    done
    [[ "$vol" =~ ^${disk}s[0-9]+$ ]] || return 1
    diskutil info -plist "/dev/$vol" > "$tmp/vol" || return 1
    mount=$(get vol MountPoint)
    name=$(get vol VolumeName)
    bytes=$(get vol TotalSize)
    uuid=$(get vol VolumeUUID)
    partuuid=$(get vol DiskUUID)
    [[ $(get vol ParentWholeDisk) == "$disk" && $(get vol DeviceIdentifier) == "$vol" &&
       $(get vol Internal) == false && $(get vol Writable) == true &&
       $(get vol FilesystemType) == hfs && ( $(get vol Journaled) == true || $(get vol FilesystemName) == "Journaled HFS+" ) &&
       "$bytes" =~ ^[0-9]{1,16}$ && "$bytes" -ge 14000000000 &&
       "$uuid" =~ ^[a-fA-F0-9-]{36}$ && "$partuuid" =~ ^[a-fA-F0-9-]{36}$ &&
       -n "$name" && "$name" != *[[:cntrl:]]* && "$name" != */* &&
       "$name" != .* && "$mount" == "/Volumes/$name" && -d "$mount" && ! -L "$mount" ]] || return 1
    [[ ! -d "$mount/Backups.backupdb" && ( ${2:-} == finished || ! -d "$mount/System/Library/CoreServices" ) ]] || return 1
    diskutil info -plist "$mount" > "$tmp/check" || return 1
    [[ $(get check DeviceIdentifier) == "$vol" && $(get check VolumeUUID) == "$uuid" ]] || return 1
    dev=$(stat -f %d "$mount") || return 1
    for match in / "$HOME" "$app" /private/tmp; do
        local other
        other=$(stat -f %d "$match") || return 1
        [[ -n "$dev" && -n "$other" && "$dev" != "$other" ]] || return 1
    done
    identity="$disk:$vol:$uuid:$partuuid:$bytes:$mount"
}
scan(){ diskutil list -plist external physical > "$tmp/list" || fail 'Cannot read the external disk list.'; }
recheck(){
    scan
    inspect "$slot" && [[ "$identity" == "$expected" ]] || fail 'USB selection changed or disconnected. Start again.'
}
printf '\nEligible USB volumes · use a dedicated 32 GB or larger flash drive\n'
scan
slots=(); ids=(); i=0
while get list "AllDisksAndPartitions:$i:DeviceIdentifier" >/dev/null; do
    if inspect "$i"; then
        slots+=("$i"); ids+=("$identity")
        printf '  %d  %s  ·  %d GB  ·  /dev/%s\n' "${#ids[@]}" "$name" "$((bytes/1000000000))" "$vol"
    fi
    i=$((i+1))
done
(( ${#ids[@]} )) || fail 'No eligible USB drive. Use a mounted, writable GUID drive with one Mac OS Extended (Journaled) data partition. Do not use a backup drive.'
choose 'Select the USB volume' "${#ids[@]}"
slot=${slots[index]}; expected=${ids[index]}
recheck
printf '\nInstaller  %s\nUSB volume  %s\nDevice  /dev/%s  ·  %d GB\n' "$app" "$mount" "$vol" "$((bytes/1000000000))"
if (( dry )); then echo 'Dry run complete. No USB changes were made.'; exit 0; fi
printf '\nWARNING: All data on this volume will be erased. Back it up first.\nType ERASE %s to proceed  ' "$vol"
IFS= read -r confirm || cancel
[[ "$confirm" == "ERASE $vol" ]] || cancel
sudo -v || fail 'Administrator authentication failed.'
check_app "$app" || fail 'Installer verification failed.'
recheck
old_disk=$disk
echo 'Check Apple’s final erase prompt. Keep the USB connected until creation and checks finish.'
sudo "$app/Contents/Resources/createinstallmedia" --volume "$mount" || fail 'Apple did not complete media creation. The volume may already have been erased.'
scan
inspect "$slot" finished && [[ "$disk" == "$old_disk" ]] || fail 'Apple finished, but the remounted USB could not be identified. Check it manually.'
found=0
for payload in "$mount"/Install\ macOS*.app; do
    [[ -d "$payload/Contents" && ! -L "$payload" ]] && found=1
done
(( found )) && diskutil verifyVolume "/dev/$vol" || fail 'Apple finished, but the installer or file system check was inconclusive. Test the USB before relying on it.'
printf '\nInstaller files found and volume verified. Test startup on a compatible Mac.\n'
echo 'Apple silicon: Shut down, hold the power button until startup options appear, then select the USB and Continue.'
echo 'Intel: Turn on the Mac while holding Option, then select the USB.'
echo 'Keep the Mac connected to the internet during installation.'
exit 0
