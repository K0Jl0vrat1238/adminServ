#!/usr/bin/env bash
# Часть 3: одновременный запуск polling-скрипта (ps) и bpftrace
# на одном и том же интервале времени. Запускать от root.
set -u
if (( EUID != 0 )); then
    echo "Запустите от root: sudo $0 [секунды]" >&2
    exit 1
fi
DURATION="${1:-10}"
DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="$DIR/results"
mkdir -p "$OUT"

BPF_ONE_LINER="tracepoint:syscalls:sys_enter_execve { @execve_calls = count(); } interval:s:${DURATION} { exit(); }"

bpftrace -e "$BPF_ONE_LINER" >"$OUT/bpftrace.txt" 2>&1 &
BPF_PID=$!

# ждём attaching probes, чтобы окна измерения ps и bpftrace совпали
for _ in $(seq 1 100); do
    grep -q 'Attaching' "$OUT/bpftrace.txt" && break
    sleep 0.1
done

bash "$DIR/workload.sh" "$DURATION" >"$OUT/workload.txt" &
WL_PID=$!
bash "$DIR/poll_ps.sh" "$DURATION" >"$OUT/poll_ps.txt"

wait "$WL_PID"
wait "$BPF_PID"

echo "=== Часть 1: ps (polling) ==="
cat "$OUT/poll_ps.txt"
echo
echo "=== Нагрузка ==="
cat "$OUT/workload.txt"
echo
echo "=== Часть 2: bpftrace (eBPF) ==="
cat "$OUT/bpftrace.txt"
