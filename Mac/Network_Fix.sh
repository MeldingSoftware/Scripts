#!/bin/bash
# Melding Software | Network Fix for macOS | Bash 3.2
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
umask 077
[[ $(uname -s) == Darwin && $EUID -ne 0 ]] || { echo 'Run Network Fix on macOS as the signed-in user without sudo.'; exit 1; }
remote=0
[[ -n "$SSH_CONNECTION$SSH_CLIENT$SSH_TTY" ]] && remote=1
key(){
    printf '%s' "$1"
    IFS= read -rsn1 answer || exit 0
    echo
}
confirm(){
    while :; do
        key "$1 [Y/N]  "
        case "$answer" in y|Y) return 0;; n|N) return 1;; esac
    done
}
hardware(){
    networksetup -listallhardwareports 2>/dev/null | awk '
        /^Hardware Port: / {wifi=($0 ~ /: (Wi-Fi|AirPort)$/)}
        /^Device: en[0-9]+$/ {print $2, (wifi ? "Wi-Fi" : "Wired/other")}'
}
power(){
    case "$(networksetup -getairportpower "$1" 2>/dev/null)" in
        *": On") echo On;; *": Off") echo Off;; *) echo Unknown;;
    esac
}
route_device(){
    route -n get "$1" default 2>/dev/null | awk '$1=="interface:" && $2 ~ /^[a-zA-Z0-9._-]+$/ {print $2; exit}'
}
row(){
    printf '  %-24s %s\n' "$1" "$2"
    rows="$rows<tr><th>$1</th><td>$2</td></tr>"
}
probe(){
    local d kind link ip label v4 v6 http rc portal other
    rows=''; wifi=''; state=Unavailable; devices=(); types=()
    printf '\nConnection check · %s\n' "$(date '+%H:%M:%S')"
    while read -r d kind; do
        [[ "$d" =~ ^en[0-9]+$ ]] || continue
        devices+=("$d"); types+=("$kind")
        if [[ "$kind" == Wi-Fi ]]; then wifi=$d; state=$(power "$d"); row "Wi-Fi power" "$state"; fi
        link=$(ifconfig "$d" 2>/dev/null | awk '$1=="status:" && ($2=="active" || $2=="inactive"){print $2;exit}')
        ip=$(ipconfig getifaddr "$d" 2>/dev/null)
        case "$ip" in
            169.254.*) label='Self-assigned IPv4' ;;
            '') label='No IPv4 address' ;;
            *) label='IPv4 assigned' ;;
        esac
        row "$kind ($d)" "${link:-Link unknown} · $label"
    done < <(hardware)
    (( ${#devices[@]} )) || row 'Hardware ports' 'No supported interface detected'
    v4=$(route_device -inet); v6=$(route_device -inet6)
    row 'IPv4 default route' "${v4:-None detected}"
    row 'IPv6 default route' "${v6:-None detected}"
    if scutil --dns 2>/dev/null | grep -q 'nameserver\['; then
        row 'DNS servers' 'Configured'
    else row 'DNS servers' 'None detected'; fi
    if scutil --proxy 2>/dev/null | grep -Eq '(HTTPEnable|HTTPSEnable|SOCKSEnable|ProxyAutoConfigEnable|ProxyAutoDiscoveryEnable) : 1'; then
        row 'Proxy settings' 'Enabled'
    fi
    local options=(-q -s --connect-timeout 4 --max-time 7)
    http=$(curl "${options[@]}" -o /dev/null -w '%{http_code}' https://www.apple.com/)
    rc=$?
    case "$rc" in
        0) row 'Apple HTTPS' "HTTP $http" ;;
        6) row 'Apple HTTPS' 'Host lookup failed' ;;
        5) row 'Apple HTTPS' 'Proxy lookup failed' ;;
        28) row 'Apple HTTPS' 'Timed out' ;;
        35|60) row 'Apple HTTPS' 'TLS or certificate error' ;;
        *) row 'Apple HTTPS' "Connection failed (curl $rc)" ;;
    esac
    if [[ $rc == 6 ]]; then row 'Hostname lookup' 'Failed for www.apple.com'
    elif [[ $rc == 0 ]]; then row 'Hostname lookup' 'Request succeeded, possibly via proxy'
    else row 'Hostname lookup' 'Inconclusive'; fi
    portal=$(curl "${options[@]}" --max-filesize 32768 http://captive.apple.com/hotspot-detect.html 2>/dev/null | head -c 32768)
    case "$portal" in
        *'<BODY>Success</BODY>'*|*'<body>Success</body>'*) other=normal; row 'Sign-in check' 'Expected Apple response' ;;
        '') other=unknown; row 'Sign-in check' 'No response' ;;
        *) other=portal; row 'Sign-in check' 'Unexpected page or sign-in required' ;;
    esac
    if [[ $rc == 0 && "$http" =~ ^[23][0-9][0-9]$ ]]; then
        hint='Apple HTTPS is reachable. If one app still fails, check that app and its proxy settings.'
    elif [[ "$other" == portal ]]; then
        hint='Open a browser and complete any network sign-in before changing settings.'
    elif [[ -z "$v4$v6" ]]; then
        hint='No default route detected. Check the cable or Wi-Fi connection, then refresh the affected interface.'
    elif [[ $rc == 6 ]]; then
        hint='Name lookup failed. Try clearing the DNS cache, then check your DNS service.'
    elif [[ $rc == 35 || $rc == 60 ]]; then
        hint='Check the clock, certificates and network sign-in. Do not bypass certificate warnings.'
    else
        hint='The Apple test did not confirm connectivity. Check another site, the router and any managed VPN or proxy.'
    fi
    if [[ "$other" == portal && $rc == 0 ]]; then hint="$hint The sign-in check differed from the expected response."; fi
    printf '\n%s\n' "$hint"
    current="<table>$rows</table><p>$hint</p>"
}
restore_wifi(){
    [[ -n "$pending" ]] || return 0
    sudo -n networksetup -setairportpower "$pending" on || {
        echo 'Automatic Wi-Fi restoration failed. Turn Wi-Fi on from Control Center.'
        return 1
    }
    pending=''
}
pending=''
trap 'restore_wifi' EXIT
trap 'exit 130' INT TERM HUP
changes=''
record(){
    printf '%s\n' "$1"
    changes="$changes<li>$(date '+%H:%M:%S') · $1</li>"
}
dns(){
    confirm 'Clear local DNS caches? Administrator access is required.' || return
    sudo -v || { echo 'Authorization failed.'; return; }
    if sudo -n dscacheutil -flushcache && sudo -n killall -HUP mDNSResponder; then
        record 'DNS cache refresh requested.'
    else record 'DNS cache refresh did not complete.'; fi
    probe
}
refresh(){
    local i selection device
    (( ${#devices[@]} )) || { echo 'No interfaces available. Press R to check again.'; return; }
    for ((i=0;i<${#devices[@]};i++)); do
        printf '  %d  %s (%s)\n' "$((i+1))" "${types[i]}" "${devices[i]}"
    done
    printf 'Interface number (Return cancels)  '
    IFS= read -r selection || exit 0
    [[ -n "$selection" ]] || return
    [[ "$selection" =~ ^[1-9][0-9]?$ && $selection -le ${#devices[@]} ]] || { echo 'Invalid interface.'; return; }
    device=${devices[selection-1]}
    confirm "Refresh $device? This may interrupt transfers, calls or remote sessions." || return
    sudo -v || { echo 'Authorization failed.'; return; }
    hardware | grep -Fqx "$device ${types[selection-1]}" || { echo 'Interface changed. Press R to rescan.'; return; }
    if sudo -n scutil --renew "$device"; then record "Requested configuration refresh on $device."; sleep 3
    else record "Configuration refresh failed on $device."; fi
    probe
}
wireless(){
    local action
    case "$state" in
        On) action='Restart Wi-Fi? This disconnects Wi-Fi and may interrupt transfers, calls and remote sessions.' ;;
        Off) action='Turn Wi-Fi on?' ;;
        *) echo 'No Wi-Fi adapter with a known power state. Press R to check again.'; return ;;
    esac
    confirm "$action" || return
    sudo -v || { echo 'Authorization failed.'; return; }
    hardware | grep -Fqx "$wifi Wi-Fi" && [[ $(power "$wifi") == "$state" ]] ||
        { echo 'Wi-Fi changed. Press R to rescan.'; return; }
    if [[ $state == On ]]; then
        pending=$wifi
        if ! sudo -n networksetup -setairportpower "$wifi" off; then
            record 'Wi-Fi could not be switched off.'
            restore_wifi; probe; return
        fi
        sleep 2
    fi
    pending=$wifi
    if restore_wifi; then record 'Wi-Fi power on requested. Allow time to reconnect.'; sleep 5
    else record 'Wi-Fi power on failed. Check Control Center.'; fi
    probe
}
report(){
    local dir="$HOME/Desktop" file
    [[ -d "$dir" && -w "$dir" ]] || dir=$HOME
    file="$dir/Network-Fix-$(date '+%Y%m%d-%H%M%S')-$$-$RANDOM.html"
    (set -C; cat > "$file" <<HTML
<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Network Fix · Melding Software</title>
<style>body{margin:6vh auto;padding:0 5%;max-width:860px;background:#111318;color:#f4f5fb;font:16px/1.5 system-ui}header{color:#ff8287;letter-spacing:.14em;font-weight:bold;font-size:13px}h1{font-size:40px;margin:6px 0}p,li{color:#c8d1dd}table{border-collapse:collapse;width:100%;background:#1c222b}th,td{padding:12px;text-align:left;border-bottom:1px solid #343c47}th{width:40%}@media print{body,table{background:white}body,p,li,header{color:black}}</style>
<header>MELDING SOFTWARE</header><h1>Network Fix</h1><p>$(date '+%Y-%m-%d %H:%M:%S')</p>
<h2>Initial check</h2>$initial<h2>Actions</h2><ul>${changes:-<li>No repairs requested.</li>}</ul>
<h2>Latest check</h2>$current<p>Results reflect this Mac’s connection to Apple at the time of the check. A working proxy can mask local DNS problems.</p></html>
HTML
    ) || { echo 'Report could not be saved.'; return; }
    printf 'Saved  %s\n' "$file"
    open "$file" || echo 'Open the report manually.'
}
printf '\033[1;31mNetwork Fix\033[0m\nChecks contact www.apple.com and captive.apple.com. No automatic repairs.\n'
probe
initial=$current
while :; do
    printf '\n1  Clear DNS caches     2  Refresh interface     3  Turn on or restart Wi-Fi\nR  Recheck              S  Save HTML report      0  Exit\n'
    key 'Select an option  '
    case "$answer" in
        1) dns ;;
        2|3) if (( remote )); then echo 'Use a local session for connection changes.'
             elif [[ $answer == 2 ]]; then refresh; else wireless; fi ;;
        r|R) probe ;;
        s|S) report ;;
        0) exit 0 ;;
    esac
done
