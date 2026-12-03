#!/usr/bin/env bash
# ДОПОЛНЕНИЕ СВЕРХ ЗАДАНИЯ (не требуется по zadacha.md).
# Генератор нагрузки для демонстрации роста счётчиков на дашборде:
#   - короткие процессы -> ebpf_process_forks_total
#   - запись/чтение файла -> ebpf_disk_bytes_total / ebpf_vfs_bytes_total
#   - HTTP-запросы -> ebpf_tcp_established_total
# Запуск: bash scripts/loadgen.sh [длительность_сек, по умолчанию 60]
set -u
DUR="${1:-60}"
TMP="$(mktemp /tmp/lab3-load.XXXXXX)"
trap 'rm -f "$TMP"' EXIT
END=$((SECONDS + DUR))
echo "Нагрузка ${DUR}s (pid $$)..."
while [ "$SECONDS" -lt "$END" ]; do
    for _ in $(seq 1 50); do /bin/true; done
    dd if=/dev/zero of="$TMP" bs=1M count=8 conv=fsync status=none
    dd if="$TMP" of=/dev/null bs=1M status=none
    curl -s -o /dev/null http://localhost:9090/-/ready || true
    sleep 0.2
done
echo "Готово."
