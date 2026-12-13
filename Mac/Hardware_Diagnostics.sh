#!/bin/bash
# Melding Software | Hardware Diagnostics for macOS
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
umask 077
if [ "$(uname -s)" != Darwin ]; then echo "Hardware Diagnostics requires macOS."; exit 1; fi
printf '\033[1;31mHardware Diagnostics\033[0m\n\n'
case "$1" in
 --quick) mode=Quick ;;
 --extended) mode=Extended ;;
 *) printf '  1  Quick      ~2–4 minutes\n  2  Extended   ~12–30+ minutes, including volume verification\n\nSave open work and connect power. Ctrl+C cancels.\nChoose 1 or 2  '
    while read -rsn1 key; do case "$key" in 1) mode=Quick; break;; 2) mode=Extended; break;; esac; done
    echo; [ -n "$mode" ] || exit 0 ;;
esac
cpu=45; gpu=30; mb=64; passes=1
if [ "$mode" = Extended ]; then cpu=420; gpu=240; mb=256; passes=4; fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/melding.XXXXXXXX") || exit 1
jobs_list=""
stop_jobs(){
    local p
    for p in $jobs_list; do kill "$p" 2>/dev/null; done
    for p in $jobs_list; do wait "$p" 2>/dev/null; done
    jobs_list=""
}
cleanup(){ stop_jobs; rm -rf "$tmp"; }
trap cleanup EXIT
trap 'echo "Cancelled."; exit 130' INT TERM HUP
dest="$HOME/Desktop"
[ -d "$dest" ] && [ -w "$dest" ] || dest="$HOME"
started=$SECONDS
escape(){ printf '%s' "$1" | sed 's/\&/\&amp;/g;s/</\&lt;/g;s/>/\&gt;/g'; }
ok=0; bad=0; incomplete=0
row(){
    case "$2" in Pass) ((ok++));; Fail) ((bad++));; Incomplete) ((incomplete++));; esac
    printf '  %-23s %-12s %s\n' "$1" "$2" "$3"
    printf '<section><strong>%s</strong><b class="%s">%s</b><span>%s</span></section>\n' "$(escape "$1")" "$2" "$2" "$(escape "$3")" >> "$tmp/rows"
}
model=$(sysctl -n hw.model)
chip=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || uname -m)
ram=$(sysctl -n hw.memsize)
os=$(sw_vers -productVersion)
cores=$(sysctl -n hw.logicalcpu)
printf '\n%s · %s · %s GB · macOS %s\n\n' "$mode" "$model" "$((ram/1073741824))" "$os"
# Battery condition reported by macOS, with no guessed wear thresholds.
power=$(system_profiler SPPowerDataType 2>/dev/null)
field(){ printf '%s\n' "$power" | awk -F ': ' -v key="$1" '$1 ~ ("^[ ]*"key"$"){print $2;exit}'; }
condition=$(field Condition)
cycles=$(field 'Cycle Count')
capacity=$(field 'Maximum Capacity')
case "$condition" in
 Normal) state=Pass ;;
 'Service Recommended'|'Replace Now'|'Replace Soon'|'Service Battery') state=Fail ;;
 *) state=Incomplete ;;
esac
if [ -z "$condition" ] && [[ "$model" != *Book* ]] && [ -n "$model" ]; then
    row Battery NA 'No internal battery expected'
else
    row Battery "$state" "${condition:-Condition unavailable} · ${cycles:-?} cycles · maximum capacity ${capacity:-unknown}"
fi
volume=/
[ -d /System/Volumes/Data ] && volume=/System/Volumes/Data
info=$(diskutil info "$volume" 2>/dev/null)
smart=$(printf '%s\n' "$info" | awk -F ': *' '/SMART Status/{print $2;exit}')
case "$smart" in Verified) state=Pass;; Failing*) state=Fail;; *) state=Incomplete;; esac
row 'Storage SMART' "$state" "${smart:-Unavailable} · $volume"
free=$(df -k "$volume" | awk 'END{print $4}')
row 'Free space' Info "$((free/1048576)) GiB on the selected volume"
thermal(){
    osascript -l JavaScript -e 'ObjC.import("Foundation"); Number($.NSProcessInfo.processInfo.thermalState)' 2>/dev/null
}
blocked=0; peak=0
guard(){
    local t
    [ "$blocked" = 0 ] || return 1
    t=$(thermal)
    case "$t" in 0|1) [ "$t" -gt "$peak" ] && peak=$t; return 0;;
      2|3) reason='Serious or critical thermal pressure';;
      *) reason='Thermal monitoring unavailable';;
    esac
    blocked=1; return 1
}
# Workers signal mismatches with exit 10. Other errors mean incomplete coverage.
monitor(){
    local p code end=$((SECONDS+$1)) alive
    result=Pass
    while :; do
        alive=0
        for p in $jobs_list; do if kill -0 "$p" 2>/dev/null; then alive=1; fi; done
        [ "$alive" = 1 ] || break
        if ! guard; then stop_jobs; result=Incomplete; return; fi
        if [ "$SECONDS" -ge "$end" ]; then stop_jobs; result=Incomplete; return; fi
        sleep 2
    done
    for p in $jobs_list; do
        wait "$p"; code=$?
        if [ "$code" = 10 ]; then result=Fail
        elif [ "$code" != 0 ] && [ "$result" != Fail ]; then result=Incomplete; fi
    done
    jobs_list=""
}
if guard && [ "${cores:-0}" -gt 0 ] && perl -MDigest::SHA -e 1 2>/dev/null; then
    echo "Running CPU checks for $cpu seconds…"
    for ((i=0;i<cores;i++)); do
        perl -MDigest::SHA=sha256_hex -e '
            my $end=time+$ARGV[0]; my $block="\0"x(16*1024*1024);
            do {exit 10 unless sha256_hex($block) eq "080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e"} while time<$end;
        ' "$cpu" &
        jobs_list="$jobs_list $!"
    done
    monitor $((cpu+30))
    row CPU "$result" "$cores SHA-256 workers · target $cpu s"
else row CPU Incomplete "${reason:-Perl SHA module unavailable}"; fi
if guard && command -v perl >/dev/null; then
    echo "Checking a $mb MiB memory sample…"
    perl -e '
        my ($size,$passes)=@ARGV; my @blocks;
        for (1..$passes) {
            for my $pattern (0x55,0xaa,0xff,0x00) {
                for my $i (0..$size-1) { $blocks[$i]=pack("CC",$pattern,$i)x524288 }
                for my $i (reverse 0..$size-1) { exit 10 if $blocks[$i] ne (pack("CC",$pattern,$i)x524288) }
            }
        }
    ' "$mb" "$passes" &
    jobs_list=$!; monitor 120
    row Memory "$result" "$mb MiB sample · $passes pattern set(s)"
else row Memory Incomplete "${reason:-Perl unavailable}"; fi
if guard && xcode-select -p >/dev/null 2>&1 && xcrun -f swiftc >/dev/null 2>&1; then
    echo "Preparing Metal workload ($gpu seconds)…"
    cat > "$tmp/check.swift" <<'SWIFT'
import Foundation
import Metal
guard let device = MTLCreateSystemDefaultDevice(), let queue = device.makeCommandQueue() else { exit(2) }
let source = """
#include <metal_stdlib>
using namespace metal;
kernel void check(device uint *out [[buffer(0)]], constant uint &seed [[buffer(1)]], uint id [[thread_position_in_grid]]) {
    uint x = id ^ seed;
    for(uint i=0;i<256;i++) x = (x ^ (x >> 13)) * 1664525u + 1013904223u;
    out[id]=x;
}
"""
let library = try device.makeLibrary(source:source, options:nil)
let count = 1048576
guard let fn = library.makeFunction(name:"check"),
      let buf = device.makeBuffer(length:count*4, options:.storageModeShared) else { exit(2) }
let pipeline = try device.makeComputePipelineState(function:fn)
let ptr = buf.contents().bindMemory(to:UInt32.self,capacity:count)
let end = ProcessInfo.processInfo.systemUptime + Double(CommandLine.arguments[1])!
var seed: UInt32 = 0
repeat {
    autoreleasepool {
        seed &+= 1
        guard let cmd = queue.makeCommandBuffer(), let enc = cmd.makeComputeCommandEncoder() else { exit(2) }
        enc.setComputePipelineState(pipeline)
        enc.setBuffer(buf,offset:0,index:0)
        enc.setBytes(&seed,length:4,index:1)
        enc.dispatchThreadgroups(MTLSize(width:count/64,height:1,depth:1),threadsPerThreadgroup:MTLSize(width:64,height:1,depth:1))
        enc.endEncoding()
        cmd.commit()
        cmd.waitUntilCompleted()
        guard cmd.status == .completed else { exit(3) }
        for j in 0..<16 {
            let i = (Int(seed) + j*65536) % count
            var x = UInt32(i) ^ seed
            for _ in 0..<256 { x = ((x ^ (x >> 13)) &* 1664525) &+ 1013904223 }
            if ptr[i] != x { exit(10) }
        }
    }
} while ProcessInfo.processInfo.systemUptime < end
print(device.name)
SWIFT
    xcrun swiftc -O "$tmp/check.swift" -o "$tmp/check" 2>"$tmp/error" &
    jobs_list=$!; monitor 120
    if [ "$result" = Pass ] && guard; then
        "$tmp/check" "$gpu" > "$tmp/device" 2>>"$tmp/error" &
        jobs_list=$!; monitor $((gpu+30))
    else
        result=Incomplete
    fi
    case "$result" in
        Pass) detail="$(cat "$tmp/device") · Metal compute · $gpu s";;
        Fail) detail='Metal output mismatch';;
        *) detail="${reason:-Metal workload could not finish or timed out}"; head -3 "$tmp/error";;
    esac
    row GPU "$result" "$detail"
else row GPU Incomplete "${reason:-Swift developer tools unavailable}"; fi
if [ "$blocked" = 1 ]; then row 'Thermal pressure' Incomplete "$reason · remaining load tests stopped"
elif [ "$peak" = 1 ]; then row 'Thermal pressure' Info 'Highest sampled state was fair'
else row 'Thermal pressure' Info 'Highest sampled state was nominal'; fi
if [ "$mode" = Extended ]; then
    if [ "$blocked" = 1 ]; then row 'File system' Incomplete "$reason"
    else
        echo "Verifying $volume with diskutil. This can take a while…"
        diskutil verifyVolume "$volume" > "$tmp/verify" 2>&1 &
        jobs_list=$!
        wait "$jobs_list"; code=$?; jobs_list=""
        if [ "$code" = 0 ]; then row 'File system' Pass "$volume verified"
        elif grep -Eiq 'was found to be corrupt|appears to be corrupt|needs to be repaired' "$tmp/verify"; then row 'File system' Fail 'Volume verification reported corruption'
        else row 'File system' Incomplete "$(tail -2 "$tmp/verify")"; fi
    fi
fi
elapsed=$((SECONDS-started))
summary='Completed checks passed'
if [ "$bad" -gt 0 ]; then summary='Failed checks detected'
elif [ "$incomplete" -gt 0 ]; then summary='Some checks were incomplete'; fi
report=$(mktemp "$dest/Hardware-Diagnostics-$(date +%Y%m%d-%H%M%S)-XXXXXX") || exit 1
mv "$report" "$report.html" || exit 1
report="$report.html"
cat > "$report" <<HTML
<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Hardware Diagnostics · $mode</title>
<style>
body{background:#101216;color:#f4f5fa;font:16px/1.55 system-ui;margin:6vh auto;padding:0 5%;max-width:900px}
header{color:#ff7078;letter-spacing:.16em;font-size:13px;font-weight:750}
h1{font-size:clamp(28px,5vw,46px);letter-spacing:-.04em;margin:6px 0}
p,span,footer{color:#bdc5d2}article{background:#1d222b;border-radius:12px;padding:20px 24px;margin:26px 0}
section{display:grid;grid-template-columns:175px 115px 1fr;gap:12px;border-bottom:1px solid #343942;padding:16px 0}
.Pass{color:#68dfac}.Fail{color:#ff7880}.Incomplete{color:#ffcc73}.Info,.NA{color:#a6bde4}
footer{font-size:14px;margin-top:30px}span{overflow-wrap:anywhere}
@media(max-width:620px){section{grid-template-columns:1fr auto}span{grid-column:1/-1}}
@media print{body,article{background:white}body *{color:black!important}}
</style>
<header>MELDING SOFTWARE</header><h1>Hardware Diagnostics</h1>
<p>$mode · $(date '+%b %d, %Y %H:%M') · $((elapsed/60)) min $((elapsed%60)) s<br>
$(escape "$model") · $(escape "$chip") · $((ram/1073741824)) GB · macOS $(escape "$os")</p>
<article><strong>$summary</strong><br>$ok passed &nbsp; · &nbsp; $bad failed &nbsp; · &nbsp; $incomplete incomplete</article>
$(cat "$tmp/rows")
<footer>Results cover only the checks shown. Memory is sampled. Thermal pressure is a system state, not a temperature reading. SMART reports drive status. Extended mode also checks the file system. A failure warrants further diagnosis before replacing parts. For persistent issues, run Apple Diagnostics.</footer></html>
HTML
if [ $? -ne 0 ]; then echo 'Unable to save report.'; exit 1; fi
printf '\n%s · %s passed · %s failed · %s incomplete\n%s\n' "$summary" "$ok" "$bad" "$incomplete" "$report"
open "$report" || echo 'Open the report manually.'
exit 0
