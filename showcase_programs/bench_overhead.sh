#!/usr/bin/env bash
# Measures how much each tool slows down dyn_thrash (1,000,000 getpid calls).
# Produces bench_results.csv and prints mean / std. dev. per configuration.
#   sudo ./bench_overhead.sh       (5 runs per configuration)
#   sudo ./bench_overhead.sh 10    (10 runs)
set -u
RUNS=${1:-5}
cd "$(dirname "$0")"
OUT=bench_results.csv
echo "config,run,seconds" > "$OUT"

[ -x ./dyn_thrash ] || { echo "build dyn_thrash first (make dyn_thrash)"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "run with sudo (DMAAUS needs root)"; exit 1; }

measure() {            # measure <label> <command...>
  local label=$1; shift
  for i in $(seq 1 "$RUNS"); do
    local s e
    s=$(date +%s%N)
    "$@" >/dev/null 2>&1
    e=$(date +%s%N)
    echo "$label,$i,$(awk -v a="$s" -v b="$e" 'BEGIN{printf "%.4f", (b-a)/1e9}')" | tee -a "$OUT"
  done
}

measure baseline        ./dyn_thrash
measure strace_count    strace -c -f -o /dev/null ./dyn_thrash
measure strace_full     strace -f -o /tmp/bench_strace.out ./dyn_thrash

# DMAAUS: start once, wait until its probes are attached, then run the target.
# Only the needed lines are kept, since trace mode prints ~1,000,000 blocks per run.
python3 -u ebpf_debugger_1.py dyn_thrash --mode=trace \
  > >(grep --line-buffered -E "Listening for process execution|FREQUENCY SUMMARY|^ +sys_getpid +Process|lost" > /tmp/bench_dmaaus.log) 2>&1 &
DPID=$!
for _ in $(seq 1 60); do grep -q "Listening for process execution" /tmp/bench_dmaaus.log && break; sleep 1; done
grep -q "Listening for process execution" /tmp/bench_dmaaus.log || { echo "DMAAUS did not start; see /tmp/bench_dmaaus.log"; kill $DPID; exit 1; }
measure dmaaus_trace    ./dyn_thrash
sleep 2
kill -INT $DPID; wait $DPID 2>/dev/null

echo
echo "config          runs   mean(s)   std(s)   slowdown"
awk -F, 'NR>1 {n[$1]++; s[$1]+=$3; q[$1]+=$3*$3; if(!($1 in o)) o[$1]=++k}
END { for (c in o) ord[o[c]]=c; base=s["baseline"]/n["baseline"];
      for (i=1;i<=k;i++) { c=ord[i]; m=s[c]/n[c]; v=q[c]/n[c]-m*m; if(v<0)v=0;
        printf "%-15s %4d %9.4f %8.4f %8.1fx\n", c, n[c], m, sqrt(v), m/base } }' "$OUT"
echo
echo "Count check (should be 1000000 on each line):"
grep -E "^ +sys_getpid +Process" /tmp/bench_dmaaus.log || echo "  (frequency summary not found in /tmp/bench_dmaaus.log)"
