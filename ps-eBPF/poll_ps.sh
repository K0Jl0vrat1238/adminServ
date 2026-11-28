#!/usr/bin/env bash
# Часть 1: polling-мониторинг процессов через ps.
# Ядерные потоки отсекаются: их args в ps выглядят как [name].
set -u
DURATION="${1:-10}"

declare -A seen=()
snapshots=0
end=$((SECONDS + DURATION))

while (( SECONDS < end )); do
    while read -r pid; do
        seen["$pid"]=1
    done < <(ps -eo pid=,args= | awk '$2 !~ /^\[/ {print $1}')
    snapshots=$((snapshots + 1))
done

echo "Время опроса, с:                  ${DURATION}"
echo "Снимков ps за время опроса:       ${snapshots}"
echo "Уникальных процессов увидел ps:   ${#seen[@]}"
