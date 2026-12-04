#!/bin/bash
# Usage: scripts/bench-runtime.sh <binary> <profile> <scenario: idle|up|apps|vpnonly> [seconds]
# Dashboard at 80x24 in tmux; after 10 s warm-up, measures over <seconds>:
# CPU (own + reaped children), RSS (start/end/peak), threads, and programs it ran.
bin=$1 profile=$2 scen=$3 secs=${4:-60}
label=$("$bin" --version | awk '{print $2}')
V=(sudo -n env SUDO_UID="$(id -u)" SUDO_GID="$(id -g)" SUDO_USER="$USER" "$bin")
tck=$(getconf CLK_TCK)
cleanup() {
  tmux send-keys -t perfui q 2>/dev/null; sleep 2; tmux kill-session -t perfui 2>/dev/null
  "${V[@]}" killswitch off >/dev/null 2>&1; "${V[@]}" down >/dev/null 2>&1
}
trap cleanup EXIT
"${V[@]}" down >/dev/null 2>&1
case $scen in up|apps|vpnonly) "${V[@]}" up "$profile" >/dev/null 2>&1 || { echo "could not connect $profile" >&2; exit 1; } ;; esac
[ "$scen" = vpnonly ] && "${V[@]}" killswitch vpn-only >/dev/null 2>&1
tmux kill-session -t perfui 2>/dev/null
tmux new-session -d -s perfui -x 80 -y 24 "${V[*]}"
sleep 3
pid=$(pgrep -n -x vortix)
case $scen in apps|vpnonly) tmux send-keys -t perfui F3; tmux send-keys -t perfui f ;; esac
sleep 10
cpu() { awk -v t="$tck" '{print ($14+$15+$16+$17)/t}' "/proc/$pid/stat"; }
rss() { sudo -n awk '/VmRSS/{print $2}' "/proc/$pid/status"; }
c0=$(cpu); r0=$(rss)
execs_dir=$(mktemp -d)
execs_file=$execs_dir/execs
sudo -n timeout "$secs" bpftrace -q -e "tracepoint:sched:sched_process_exec /curtask->real_parent->tgid == $pid/ { @[comm] = count(); }" -o "$execs_file" &
peak=$r0
for _ in $(seq 1 "$secs"); do sleep 1; r=$(rss); [ "${r:-0}" -gt "$peak" ] && peak=$r; done
wait
c1=$(cpu); r1=$(rss); thr=$(find "/proc/$pid/task" -mindepth 1 -maxdepth 1 | wc -l)
execs=$(grep -E "^@" "$execs_file" | sed -E 's/@\[(.*)\]: ([0-9]+)/\1=\2/' | tr '\n' ' ')
total=$(grep -E "^@" "$execs_file" | awk -F': ' '{s+=$2} END{print s+0}')
sudo -n rm -rf "$execs_dir"
awk -v l="$label" -v s="$scen" -v c0="$c0" -v c1="$c1" -v secs="$secs" -v r0="$r0" -v r1="$r1" -v pk="$peak" -v th="$thr" -v tot="$total" -v ex="$execs" \
  'BEGIN{printf "%-6s %-8s cpu=%5.2f%%  rss_kb start=%d end=%d peak=%d  threads=%d  execs/min=%.0f  [%s]\n", l, s, (c1-c0)/secs*100, r0, r1, pk, th, tot*60/secs, ex}'
