#!/usr/bin/env bash
# Генератор короткоживущих процессов: fork+exec /bin/true в цикле.
# Каждый процесс живёт ~1 мс — между снимками ps такие процессы не видны.
set -u
DURATION="${1:-10}"
n=0
end=$((SECONDS + DURATION))

while (( SECONDS < end )); do
    /bin/true
    n=$((n + 1))
done

echo "Генератор создал процессов:       ${n}"
