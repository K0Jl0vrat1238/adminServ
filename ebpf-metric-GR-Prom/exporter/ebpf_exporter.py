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
