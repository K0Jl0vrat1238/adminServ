<div align="center">

# Администрирование серверов

**Лабораторные работы**

Давыдов Андрей Юрьевич · группа ИКС-23-1Б

</div>

---

## Содержание

| № | Лабораторная работа | Описание | Технологии |
|:-:|---|---|---|
| 1 | [Резервное копирование с отправкой на FTP](backup) | Shell-скрипт бэкапа каталога с автоматическим поиском FTP-сервера в заданной сети и запуском по расписанию | `Bash` `systemd timer` `FTP` |
| 2 | [Мониторинг процессов: ps против eBPF](ps-eBPF) | Доказательство того, что polling-утилиты теряют короткоживущие процессы: сравнение `ps` и `bpftrace` | `Bash` `ps` `bpftrace` `eBPF` |
 3 | [Конвейер мониторинга: eBPF - Prometheus - Grafana](ebpf-metric-GR-Prom) | Полный pipeline: BCC-экспортёр с 5 счётчиками ядра отдаёт метрики через `prometheus_client`, Prometheus и Grafana в Docker, дашборд из 7 панелей. | `Python` `BCC/eBPF` `prometheus_client` `Docker` `Prometheus` `Grafana` |
---

<div align="center">

Каждая папка содержит скрипты, отчёт `README.md'

</div>
