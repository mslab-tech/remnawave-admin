#!/usr/bin/env python3
# Использование: cdn-dump.py <IPv4 клиента>
#
# Диагностика CDN-шейпинга на ноде (только чтение): показывает карты
# rws_cfg, rws_ports, rws_cdn_rules целиком и записи rws_cdn_clients /
# rws_cdn_states для метки указанного клиента. Часы down_last/up_next
# печатаются относительно текущего CLOCK_MONOTONIC: «+1.4с» — очередь
# скачивания клиента на 1.4 с; значения выше горизонта (+2 с) — аномалия.
#
# Запускать на хосте ноды: python3 scripts/cdn-dump.py 5.165.208.52
import json, struct, subprocess, sys, time
AGENT = 'remnawave-node-agent'
o = sys.argv[1].split('.')
label = struct.pack('>8H', 0xfd00, 1, 0, 0, *(int(x, 16) for x in o))

def sh(*a): return subprocess.run(a, capture_output=True, text=True)
def bt(*a):
    r = sh('docker', 'exec', AGENT, 'bpftool', '-j', *a)
    try: return json.loads(r.stdout)
    except Exception: return None
raw = lambda v: bytes(int(x, 16) for x in v)

pid = sh('tc', 'filter', 'show', 'dev', 'lo', 'ingress').stdout.split(' id ')[1].split()[0]
ids = {bt('map', 'show', 'id', str(m))['name']: m for m in bt('prog', 'show', 'id', pid)['map_ids']}
now = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
print('карты:', ids)

def show(name, only_label=False):
    if name not in ids:
        print(name + ': нет такой карты'); return
    for e in bt('map', 'dump', 'id', str(ids[name])) or []:
        k, v = raw(e['key']), raw(e['value'])
        if only_label and label not in k:
            continue
        n = len(v) // 8
        words = struct.unpack('<%dQ' % n, v[:n * 8]) if n else ()
        rel = [('%+.1fс' % ((w - now) / 1e9)) if w > 10**14 else str(w) for w in words]
        print(name, 'ключ', k.hex(' '), 'значение', rel or list(v))

for n in ('rws_cfg', 'rws_ports', 'rws_cdn_rules'):
    show(n)
show('rws_cdn_clients', True)
show('rws_cdn_states', True)
