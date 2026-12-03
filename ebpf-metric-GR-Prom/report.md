# Лабораторная работа №3
## Конвейер мониторинга: eBPF ➔ Prometheus ➔ Grafana

**Выполнил:** Давыдов Андрей Юрьевич, группа ИКС-23-1Б
**ОС:** Debian GNU/Linux 13 (trixie), ядро 6.12.113+deb13-amd64

---

## 1. Цель работы

Настроить полный конвейер мониторинга низкоуровневых системных событий: сбор метрик в ядре ОС через eBPF, сохранение в базу временных рядов Prometheus и визуализация на дашборде Grafana, с использованием контейнеризации Docker.

## 2. Архитектура решения

Выбран **вариант A (кастомная интеграция)** из двух разрешённых заданием способов доставки метрик:

- **eBPF-экспортёр на хосте** — собственный Python-скрипт на BCC: BPF-программы в ядре инкрементируют счётчики в eBPF maps, пользовательская часть читает maps и отдаёт метрики через **официальную клиентскую библиотеку `prometheus_client`** (HTTP-эндпоинт `:9435/metrics`). Универсальные экспортеры (node_exporter, textfile_collector) не используются — запрет задания соблюдён.
- **Prometheus и Grafana в Docker** (docker-compose). Prometheus скрапит экспортёр на хосте через `host.docker.internal:9435` (`extra_hosts: host-gateway`), интервал 5 с.
- Экспортёр на хосте собирает метрики **всей машины**, а не изолированной контейнерной среды.

```
┌────────────────────────── Хост (Debian 13) ──────────────────────────┐
│  ядро: tracepoints/kretprobes ──► eBPF maps (BPF_HASH)                │
│                    ▲                        │ чтение при scrape      │
│  ebpf_exporter.py (BCC + prometheus_client) ─┘                        │
│                    │ HTTP :9435/metrics                               │
└────────────────────┼──────────────────────────────────────────────────┘
                     │ host.docker.internal (host-gateway)
┌────────────────────┼──────────── Docker ─────────────────────────────┐
│   Prometheus :9090 ┘  (scrape 5s, TSDB)                              │
│        ▲                                                              │
│        │ http://prometheus:9090 (datasource, access: proxy)           │
│   Grafana :3000  (дашборд «ЛР №3 — eBPF мониторинг», 7 панелей)       │
└───────────────────────────────────────────────────────────────────────┘
```

### Соответствие требованиям задания

| Пункт задания | Реализация |
|---|---|
| ≥ 2 счётчиков eBPF (п.2) | 5 счётчиков / 7 серий метрик (см. §3) |
| Кастомная интеграция через Prometheus Client (п.3) | `prometheus_client`, собственный коллектор, без node_exporter/textfile |
| Docker (п.4) | `docker-compose.yml`: Prometheus + Grafana, volumes, сеть |
| Дашборд с непрерывными графиками (п.5) | 7 панелей Grafana, автообновление 5 с |

## 3. Метрики eBPF

Все счётчики — монотонные counters в `BPF_HASH` (ключ `u32`, значение `u64`), инкремент атомарный (`lock_xadd`).

| Метрика | Источник в ядре | Что считает |
|---|---|---|
| `ebpf_process_forks_total` | tracepoint `sched:sched_process_fork` | созданные процессы (переиспользование метрики ЛР №2 — разрешено заданием) |
| `ebpf_disk_bytes_total{operation="read\|write"}` | tracepoint `block:block_rq_issue` | байты запросов к блочному устройству (`args->bytes`), раздельно R/W |
| `ebpf_context_switches_total` | tracepoint `sched:sched_switch` | переключения контекста планировщика |
| `ebpf_tcp_established_total` | tracepoint `sock:inet_sock_set_state` | переходы TCP-соединений в ESTABLISHED (`newstate==1 && oldstate!=1`) |
| `ebpf_vfs_bytes_total{operation="read\|write"}` | kretprobes `vfs_read` / `vfs_write` | байты, реально прочитанные/записанные через VFS (возврат функции, `ret > 0`) |

Пара «disk vs VFS» позволяет видеть разницу между файловым кэшем и реальным дисковым обменом.

## 4. Реализация экспортёра

Файл `exporter/ebpf_exporter.py` (запуск от root: eBPF требует привилегий):

```python
#!/usr/bin/env python3
"""Кастомный eBPF-экспортёр для Prometheus (ЛР №3, вариант A).

BCC-программа собирает счётчики в eBPF maps, пользовательская часть
отдаёт их через официальную библиотеку prometheus_client на :9435/metrics.
Запуск: sudo python3 ebpf_exporter.py
"""

import ctypes as ct
import time

from bcc import BPF
from prometheus_client import start_http_server
from prometheus_client.core import CounterMetricFamily, REGISTRY

LISTEN_PORT = 9435

BPF_TEXT = r"""
#include <uapi/linux/ptrace.h>

// key 0: количество созданных процессов
BPF_HASH(forks, u32, u64);
// key 0: байты чтения, key 1: байты записи (уровень блочного устройства)
BPF_HASH(disk_bytes, u32, u64);
// key 0: количество переключений контекста
BPF_HASH(ctxsw, u32, u64);
// key 0: количество переходов TCP-соединений в ESTABLISHED
BPF_HASH(tcp_est, u32, u64);
// key 0: байты vfs_read, key 1: байты vfs_write
BPF_HASH(vfs_bytes, u32, u64);

TRACEPOINT_PROBE(sched, sched_process_fork) {
    u32 key = 0;
    u64 *v = forks.lookup(&key);
    if (v) lock_xadd(v, 1);
    return 0;
}

TRACEPOINT_PROBE(block, block_rq_issue) {
    char rw = args->rwbs[0];
    u32 key;
    if (rw == 'R') key = 0;
    else if (rw == 'W') key = 1;
    else return 0;
    u64 *v = disk_bytes.lookup(&key);
    if (v) lock_xadd(v, args->bytes);
    return 0;
}

TRACEPOINT_PROBE(sched, sched_switch) {
    u32 key = 0;
    u64 *v = ctxsw.lookup(&key);
    if (v) lock_xadd(v, 1);
    return 0;
}

TRACEPOINT_PROBE(sock, inet_sock_set_state) {
    // TCP_ESTABLISHED == 1; считаем только новые установленные соединения
    if (args->newstate == 1 && args->oldstate != 1) {
        u32 key = 0;
        u64 *v = tcp_est.lookup(&key);
        if (v) lock_xadd(v, 1);
    }
    return 0;
}

int ret_vfs_read(struct pt_regs *ctx) {
    long ret = PT_REGS_RC(ctx);
    if (ret <= 0) return 0;
    u32 key = 0;
    u64 *v = vfs_bytes.lookup(&key);
    if (v) lock_xadd(v, (u64)ret);
    return 0;
}

int ret_vfs_write(struct pt_regs *ctx) {
    long ret = PT_REGS_RC(ctx);
    if (ret <= 0) return 0;
    u32 key = 1;
    u64 *v = vfs_bytes.lookup(&key);
    if (v) lock_xadd(v, (u64)ret);
    return 0;
}
"""


class EbpfCollector:
    """Читает eBPF maps при каждом scrape-запросе Prometheus."""

    def __init__(self, bpf):
        self.bpf = bpf

    def _val(self, map_name, key):
        for k, v in self.bpf[map_name].items():
            if k.value == key:
                return int(v.value)
        return 0

    def collect(self):
        yield CounterMetricFamily(
            "ebpf_process_forks_total",
            "Количество созданных процессов (sched:sched_process_fork)",
            value=self._val("forks", 0),
        )

        disk = CounterMetricFamily(
            "ebpf_disk_bytes_total",
            "Байты чтения/записи на блочное устройство (block:block_rq_issue)",
            labels=["operation"],
        )
        disk.add_metric(["read"], self._val("disk_bytes", 0))
        disk.add_metric(["write"], self._val("disk_bytes", 1))
        yield disk

        yield CounterMetricFamily(
            "ebpf_context_switches_total",
            "Переключения контекста (sched:sched_switch)",
            value=self._val("ctxsw", 0),
        )

        yield CounterMetricFamily(
            "ebpf_tcp_established_total",
            "Переходы TCP-соединений в ESTABLISHED (sock:inet_sock_set_state)",
            value=self._val("tcp_est", 0),
        )

        vfs = CounterMetricFamily(
            "ebpf_vfs_bytes_total",
            "Байты, прочитанные/записанные через VFS (kretprobe vfs_read/vfs_write)",
            labels=["operation"],
        )
        vfs.add_metric(["read"], self._val("vfs_bytes", 0))
        vfs.add_metric(["write"], self._val("vfs_bytes", 1))
        yield vfs


def main():
    b = BPF(text=BPF_TEXT)
    b.attach_kretprobe(event="vfs_read", fn_name="ret_vfs_read")
    b.attach_kretprobe(event="vfs_write", fn_name="ret_vfs_write")

    # BPF-хендлеры только lookup'ают ключи — создаём их заранее, иначе счётчики не растут
    for map_name, keys in (
        ("forks", (0,)),
        ("disk_bytes", (0, 1)),
        ("ctxsw", (0,)),
        ("tcp_est", (0,)),
        ("vfs_bytes", (0, 1)),
    ):
        for key in keys:
            b[map_name][ct.c_uint32(key)] = ct.c_uint64(0)

    REGISTRY.register(EbpfCollector(b))
    start_http_server(LISTEN_PORT)
    print(f"eBPF exporter listening on :{LISTEN_PORT}/metrics", flush=True)
    try:
        while True:
            time.sleep(60)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
```

Ключевые моменты:

- **Кастомный коллектор** (`EbpfCollector.collect`) registered в `REGISTRY`: значения читаются из maps **в момент каждого scrape-запроса**, промежуточных файлов нет.
- **Инициализация ключей**: BPF-хендлеры делают только `lookup`, поэтому ключи создаются из Python при старте — иначе счётчики никогда не появились бы в map.
- `lock_xadd` — атомарное сложение, корректно при параллельных событиях на разных CPU.
- Тип метрик — `CounterMetricFamily` (монотонные счётчики), для скорости используется `rate()` в Prometheus/Grafana.

## 5. Инфраструктура Docker

`docker-compose.yml`:

```yaml
services:
  prometheus:
    image: prom/prometheus:v2.53.0
    container_name: lab3-prometheus
    ports:
      - "9090:9090"
    volumes:
      - ./prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - prom_data:/prometheus
    extra_hosts:
      - "host.docker.internal:host-gateway"
    restart: unless-stopped

  grafana:
    image: grafana/grafana:11.1.0
    container_name: lab3-grafana
    ports:
      - "3000:3000"
    environment:
      - GF_SECURITY_ADMIN_USER=admin
      - GF_SECURITY_ADMIN_PASSWORD=admin
      - GF_USERS_ALLOW_SIGN_UP=false
    volumes:
      - ./grafana/provisioning:/etc/grafana/provisioning:ro
      - grafana_data:/var/lib/grafana
    depends_on:
      - prometheus
    restart: unless-stopped

volumes:
  prom_data:
  grafana_data:
```

`prometheus/prometheus.yml`:

```yaml
global:
  scrape_interval: 5s
  evaluation_interval: 5s

scrape_configs:
  - job_name: prometheus
    static_configs:
      - targets: ["localhost:9090"]

  - job_name: ebpf-exporter
    static_configs:
      # хост-машина из контейнера через extra_hosts: host-gateway
      - targets: ["host.docker.internal:9435"]
```

Особенности: именованные volumes для персистентности TSDB и настроек Grafana; `host-gateway` даёт контейнеру доступ к хостовому экспортёру; `restart: unless-stopped` — стек переживает перезапуск daemon/хоста (экспортёр запускается отдельно, см. §7).

## 6. Grafana: дашборд

Дашборд «ЛР №3 — eBPF мониторинг» (uid `lab3-ebpf`), 7 панелей, автообновление 5 с:

| Панель | Тип | PromQL |
|---|---|---|
| Создание процессов (forks/с) | timeseries | `rate(ebpf_process_forks_total[1m])` |
| Переключения контекста/с | timeseries | `rate(ebpf_context_switches_total[1m])` |
| Диск: чтение/запись (байт/с) | timeseries | `rate(ebpf_disk_bytes_total[1m])` (read/write) |
| VFS: чтение/запись (байт/с) | timeseries | `rate(ebpf_vfs_bytes_total[1m])` (read/write) |
| Новые TCP-соединения/с | timeseries | `rate(ebpf_tcp_established_total[1m])` |
| Всего создано процессов | stat | `ebpf_process_forks_total` |
| Всего TCP-соединений установлено | stat | `ebpf_tcp_established_total` |

### Provisioning — дополнение сверх задания

Задание требует только «настроенный дашборд». Автоматическое развёртывание datasource и дашборда через Grafana provisioning — **улучшение, не требуемое заданием** (воспроизводимость: стек поднимается одной командой без ручной настройки). Строгий вариант: создать datasource и панели вручную через UI — результат идентичен.

`grafana/provisioning/datasources/prometheus.yml`:

```yaml
apiVersion: 1

datasources:
  - name: Prometheus
    uid: prometheus
    type: prometheus
    access: proxy
    url: http://prometheus:9090
    isDefault: true
    editable: false
```

`grafana/provisioning/dashboards/provider.yml`:

```yaml
apiVersion: 1

providers:
  - name: lab3
    folder: ""
    type: file
    disableDeletion: false
    updateIntervalSeconds: 30
    allowUiUpdates: true
    options:
      path: /etc/grafana/provisioning/dashboards
      foldersFromFilesStructure: false
```

JSON дашборда: `grafana/provisioning/dashboards/ebpf-dashboard.json` (в репозитории).

## 7. Запуск и проверка

### Подготовка окружения (Debian 13)

```bash
sudo apt install python3-bpfcc python3-prometheus-client docker.io docker-compose
sudo apt install linux-headers-$(uname -r)   # обязательно для компиляции BPF через BCC
sudo usermod -aG docker $USER                # доступ к docker без sudo (после перелогина)
```

### Запуск

```bash
cd ~/4curs/adminServ/3ap
sudo bash scripts/run_exporter.sh   # экспортёр в фоне + самопроверка curl
docker compose up -d                # Prometheus + Grafana
```

### Проверка конвейера (выполнено 03.12.2026)

1. **Экспортёр** — `curl -s localhost:9435/metrics | grep ebpf_`:

```
ebpf_process_forks_total 12.0
ebpf_disk_bytes_total{operation="read"} 53248.0
ebpf_disk_bytes_total{operation="write"} 950272.0
ebpf_context_switches_total 56655.0
ebpf_tcp_established_total 6.0
ebpf_vfs_bytes_total{operation="read"} 1.602702e+06
ebpf_vfs_bytes_total{operation="write"} 1.041625e+06
```

Экспортёр в терминале — виден стандартный формат экспозиции Prometheus (`# HELP`, `# TYPE counter`), который формирует `prometheus_client`:

![Метрики экспортёра в терминале](screenshots/05-exporter-metricks.png)

2. **Prometheus** — оба target'а UP (`/api/v1/targets`): `ebpf-exporter → http://host.docker.internal:9435/metrics — up`, `prometheus — up`. Запрос `rate(ebpf_disk_bytes_total[1m])` возвращает данные (read ≈ 22 КБ/с, write ≈ 35 КБ/с).

Выполнение PromQL-запроса `rate(ebpf_disk_bytes_total[1m])` в UI Prometheus — две серии read/write с ненулевыми скоростями:

![Запрос rate в Prometheus](screenshots/03-prometheus-graph.png)

3. **Grafana** — `/api/health`: database ok; datasource и дашборд provisioned; запрос через datasource-proxy Grafana возвращает значения счётчиков.

### Скриншоты

**Prometheus Targets — обе цели UP:**

![Prometheus targets](screenshots/01-prometheus-target.png)

**Дашборд Grafana — все 7 панелей, видны два окна нагрузки (~13:20–13:23 и ~13:31–13:36):**

![Дашборд Grafana](screenshots/02-grafan-dashboard.png)

На дашборде во время нагрузки: forks ≈ 100/с, переключения контекста до ≈ 5000/с, VFS-обмен до ≈ 30 МБ/с, новые TCP-соединения ≈ 7/с; суммарно за время работы создано 42.2 тыс. процессов, установлено 3.78 тыс. TCP-соединений. Между окнами нагрузки графики возвращаются к фоновой активности системы — данные поставляются непрерывно (п.5 задания).

**Панель «Диск: чтение/запись (байт/с)» крупным планом** — отчётливо видны всплески записи (write, до ≈ 510 КБ/с) и чтения (read) в окнах нагрузки и фоновый обмен между ними:

![Панель дискового обмена](screenshots/04-grafan-panel-disk.png)

## 8. Проверка под нагрузкой — дополнение сверх задания

Генератор нагрузки `scripts/loadgen.sh` **не требуется заданием** и используется только как вспомогательное средство демонстрации: короткие процессы (`/bin/true` ×50), запись/чтение файла (`dd` 8 МБ с `fsync`), HTTP-запросы к Prometheus (`curl`). Запуск: `bash scripts/loadgen.sh 300`.

**Строгий вариант без генератора:** графики строятся и на обычной активности системы (это видно на скриншоте между окнами нагрузки: ненулевые фоновые forks, context switches, дисковый обмен). Для сдачи достаточно открыть дашборд и поработать в системе — счётчики растут без каких-либо вспомогательных скриптов.

## 9. Возникшие проблемы и решения

| Проблема | Причина | Решение |
|---|---|---|
| BCC: «Unable to find kernel headers» | не установлены заголовки текущего ядра | `sudo apt install linux-headers-$(uname -r)` |
| `AttributeError: 'HashTable' object has no attribute 'items_sum'` | `items_sum()` есть только у per-CPU maps; использован обычный `BPF_HASH` | чтение через `items()` |
| Счётчики всегда нулевые | BPF-хендлеры только `lookup`, ключи в map не создавались | инициализация ключей из Python при старте |
| sudo-скрипт: «Отказано в доступе» на `/tmp/ebpf_exporter.log` | `fs.protected_regular`: в sticky-каталоге `/tmp` нельзя перезаписать чужой файл даже root'у | `rm -f` лога перед запуском (в `run_exporter.sh`) |

## 10. Выводы

1. Построен и проверен end-to-end конвейер **eBPF ➔ Prometheus ➔ Grafana**: 5 счётчиков ядра (7 серий) собираются BCC-программами, отдаются официальной библиотекой `prometheus_client` напрямую в Prometheus (без запрещённых node_exporter/textfile_collector), визуализируются на дашборде из 7 панелей с непрерывным обновлением.
2. Инфраструктура контейнеризована (docker-compose: Prometheus + Grafana, volumes, host-gateway для доступа к хостовому экспортёру) — показаны навыки работы с Docker.
3. Практически освоены: tracepoints и kretprobes BCC, атомарные счётчики в eBPF maps, кастомные коллекторы prometheus_client, scrape-модель Prometheus, PromQL `rate()`, provisioning Grafana.
4. Дополнения сверх задания (явно помечены): provisioning Grafana (§6) и генератор нагрузки (§8); для обоих описаны строгие варианты без них.

---

## Приложение. Структура проекта

```
3ap/
├── zadacha.md                  # текст задания
├── plan.md                     # план выполнения
├── report.md                   # этот отчёт
├── exporter/
│   └── ebpf_exporter.py        # BCC + prometheus_client (:9435)
├── docker-compose.yml          # Prometheus + Grafana
├── prometheus/
│   └── prometheus.yml          # scrape-конфиг (5s)
├── grafana/provisioning/
│   ├── datasources/prometheus.yml
│   └── dashboards/
│       ├── provider.yml
│       └── ebpf-dashboard.json # 7 панелей
├── scripts/
│   ├── run_exporter.sh         # запуск экспортёра от root + самопроверка
│   └── loadgen.sh              # генератор нагрузки (дополнение)
└── screenshots/
    ├── 01-prometheus-target.png      # Prometheus: обе цели UP
    ├── 02-grafan-dashboard.png       # дашборд Grafana целиком (7 панелей)
    ├── 03-prometheus-graph.png       # PromQL rate(ebpf_disk_bytes_total[1m])
    ├── 04-grafan-panel-disk.png      # панель дискового обмена крупно
    └── 05-exporter-metricks.png      # curl :9435/metrics — формат экспозиции
```
