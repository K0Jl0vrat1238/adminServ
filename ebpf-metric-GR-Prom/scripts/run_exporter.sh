#!/usr/bin/env bash
# Запуск eBPF-экспортёра от root: sudo bash scripts/run_exporter.sh
set -euo pipefail
cd "$(dirname "$0")/.."

# /tmp с fs.protected_regular: чужой файл нельзя перезаписать даже root'у — удаляем заранее
rm -f /tmp/ebpf_exporter.log
nohup python3 exporter/ebpf_exporter.py > /tmp/ebpf_exporter.log 2>&1 &
echo "exporter PID: $!"

sleep 3
if curl -s --max-time 5 http://localhost:9435/metrics | grep -q '^ebpf_'; then
    echo "OK: метрики доступны на http://localhost:9435/metrics"
else
    echo "ОШИБКА: экспортёр не отвечает, лог ниже:"
    cat /tmp/ebpf_exporter.log
    exit 1
fi
