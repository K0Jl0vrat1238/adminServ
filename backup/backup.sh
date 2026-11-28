#!/bin/bash
# backup.sh — архивирует содержимое каталога и отправляет на первый
# ответивший FTP-сервер в заданной сети.
# Использование:
#   backup.sh <dir> <IP/n>
#   backup.sh <dir> <IP> <MASK>
# Учётные данные FTP задаются переменными окружения FTP_USER и FTP_PASS.
set -u
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

FTP_USER="${FTP_USER:-user}"
FTP_PASS="${FTP_PASS:?не задан пароль FTP (переменная окружения FTP_PASS)}"
PROBE_TIMEOUT=2

log() { echo "[$(date '+%F %T')] $*"; }
die() { echo "[$(date '+%F %T')] ОШИБКА: $*" >&2; exit 1; }

usage() {
    echo "Использование: $0 <dir> <IP/n | IP MASK>" >&2
    echo "  dir  — абсолютный путь к каталогу" >&2
    echo "  сеть — 192.0.2.0/24 или 192.0.2.10 255.255.255.0" >&2
    exit 1
}

valid_ip() {
    local octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
    [[ $1 =~ ^${octet}\.${octet}\.${octet}\.${octet}$ ]]
}

ip2int() {
    local a b c d
    IFS=. read -r a b c d <<< "$1"
    echo $(( (a << 24) | (b << 16) | (c << 8) | d ))
}

valid_mask() {
    valid_ip "$1" || return 1
    local m inv
    m=$(ip2int "$1")
    inv=$(( m ^ 0xFFFFFFFF ))
    # непрерывная маска: инверсия + 1 — степень двойки (или 0)
    (( (inv & (inv + 1)) == 0 ))
}

(( $# == 2 || $# == 3 )) || usage

dir=$1
[[ $dir == /* ]] || die "путь '$dir' не абсолютный"
[[ -d $dir ]]   || die "'$dir' не является каталогом"

if (( $# == 2 )); then
    [[ $2 == */* ]] || usage
    ip=${2%/*}
    prefix=${2#*/}
    valid_ip "$ip" || die "некорректный IP: $ip"
    [[ $prefix =~ ^[0-9]{1,2}$ ]] && (( prefix <= 32 )) || die "некорректный префикс: /$prefix"
    mask=$(( prefix == 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
else
    ip=$2
    valid_ip "$ip"        || die "некорректный IP: $ip"
    valid_mask "$3"       || die "некорректная маска: $3"
    mask=$(ip2int "$3")
fi

network=$(( $(ip2int "$ip") & mask ))
broadcast=$(( network | (mask ^ 0xFFFFFFFF) ))
first=$(( network + 1 ))
last=$(( broadcast - 1 ))
(( first <= last )) || die "в сети нет адресов хостов для перебора"

name=$(basename "$dir")
archive="/tmp/${name}_$(date +%Y%m%d_%H%M%S).tar.gz"
log "архивирую содержимое $dir -> $archive"
tar -czf "$archive" -C "$dir" . || die "не удалось создать архив"

log "перебираю $(( last - first + 1 )) адресов в поисках FTP-сервера"

for (( n = first; n <= last; n++ )); do
    cur="$(( n >> 24 & 255 )).$(( n >> 16 & 255 )).$(( n >> 8 & 255 )).$(( n & 255 ))"
    if timeout "$PROBE_TIMEOUT" bash -c "exec 3<>/dev/tcp/$cur/21" 2>/dev/null; then
        log "порт 21 открыт на $cur, пробую загрузить архив"
        if curl -sS --connect-timeout 5 -T "$archive" "ftp://$cur/" \
                --user "$FTP_USER:$FTP_PASS"; then
            log "готово: $(basename "$archive") загружен на $cur"
            rm -f "$archive"
            exit 0
        fi
        log "загрузка на $cur не удалась, продолжаю перебор"
    fi
done

die "FTP-сервер не найден; архив сохранён локально: $archive"