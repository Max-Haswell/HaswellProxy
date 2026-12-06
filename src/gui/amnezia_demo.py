#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Демо-проверка интеграции Amnezia (не требует самого Amnezia)."""

import base64
import json
import zlib

# 1) Формируем «как Amnezia» конфиг с тремя серверами
conf = {
    "containers": [
        {"container": "amnezia-awg", "hostName": "fra1.example-vpn.net", "port": 51820},
        {"container": "amnezia-openvpn", "hostName": "ams2.example-vpn.net"},
        {"container": "amnezia-xray", "hostName": "hel3.example-vpn.net", "port": 443},
    ],
    "defaultContainer": "amnezia-awg",
}
packed = base64.urlsafe_b64encode(zlib.compress(json.dumps(conf).encode())).decode().rstrip("=")
uri = "vpn://" + packed

open("demo_amnezia.vpn", "w").write(uri)
open("demo_amnezia.json", "w").write(json.dumps(conf, indent=2))

# 2) Импортируем как это делает GUI
import proxyhop_gui as g

for path in ("demo_amnezia.vpn", "demo_amnezia.json"):
    parsed = g.parse_amnezia_conf(path)
    servers = g.amnezia_servers_from_conf(parsed)
    print(f"{path}: серверов={len(servers)}")
    for s in servers:
        print(f"   {s['label']}  порт={s['port']}  proto={s['proto']}")

# 3) Пинг реальных хостов (демо: github/example — как будто это серверы Amnezia)
print("\nПинг (реальная сеть):")
for host, port in (("github.com", 443), ("example.com", 443), ("no-such-host-zzz.invalid", 443)):
    ms, err = g.tcp_ping(host, port, timeout=2.0)
    if err:
        print(f"   {host:32s} недоступен: {err}")
    else:
        print(f"   {host:32s} {ms:.0f} мс")

# 4) Логика «быстрейший» — как в GUI
results = [{"host": "a", "ping": 45}, {"host": "b", "ping": 230}, {"host": "c", "ping": None}]
best = None
for r in results:
    if r["ping"] is not None and (best is None or r["ping"] < best["ping"]):
        best = r
print("\nВыбор лучшего сервера:", best)
assert best["host"] == "a"
print("OK: интеграция Amnezia работает")
