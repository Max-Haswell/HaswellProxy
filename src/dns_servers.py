#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
dns_servers.py — известные DNS-серверы, сгруппированные по компаниям, и их замер.

Замер честный: настоящий DNS-запрос (A-запись example.com) по UDP:53, а если UDP
режут — по DoH (HTTPS). Никаких ICMP-пингов. Каждый сервер в группе проверяется
отдельно, чтобы было видно, что основной быстрее резервного — или наоборот.

Используется вкладкой «DNS» в интерфейсе. Может работать отдельно:

    python dns_servers.py
"""

import concurrent.futures as cf
import json
import os
import random
import socket
import struct
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))

# ============================================================================
# Группы DNS по компаниям
# ============================================================================

DEFAULT_GROUPS = [
    {
        "company": "Cloudflare", "country": "США",
        "note": "быстрый, приватный, поддерживает DoH/DoT",
        "servers": [
            {"name": "Основной", "ip": "1.1.1.1",
             "doh": "https://cloudflare-dns.com/dns-query?ct=application/dns-json&name=example.com&type=A"},
            {"name": "Альтернативный", "ip": "1.0.0.1",
             "doh": "https://cloudflare-dns.com/dns-query?ct=application/dns-json&name=example.com&type=A"},
        ],
    },
    {
        "company": "Google", "country": "США",
        "note": "стабильный, известный, DoH на dns.google",
        "servers": [
            {"name": "Основной", "ip": "8.8.8.8",
             "doh": "https://dns.google/resolve?name=example.com&type=A"},
            {"name": "Альтернативный", "ip": "8.8.4.4",
             "doh": "https://dns.google/resolve?name=example.com&type=A"},
        ],
    },
    {
        "company": "Quad9", "country": "Швейцария",
        "note": "блокирует известные угрозы, без логов",
        "servers": [
            {"name": "Основной", "ip": "9.9.9.9", "doh": "https://dns.quad9.net/dns-query"},
            {"name": "Альтернативный", "ip": "149.112.112.112", "doh": "https://dns.quad9.net/dns-query"},
        ],
    },
    {
        "company": "Cisco OpenDNS", "country": "США",
        "note": "фильтрация фишинга, есть семейные фильтры",
        "servers": [
            {"name": "Primary", "ip": "208.67.222.222", "doh": None},
            {"name": "Secondary", "ip": "208.67.220.220", "doh": None},
        ],
    },
    {
        "company": "AdGuard DNS", "country": "Кипр",
        "note": "блокирует рекламу и трекеры",
        "servers": [
            {"name": "Default 1", "ip": "94.140.14.14",
             "doh": "https://dns.adguard-dns.com/resolve?name=example.com&type=A"},
            {"name": "Default 2", "ip": "94.140.15.15",
             "doh": "https://dns.adguard-dns.com/resolve?name=example.com&type=A"},
        ],
    },
    {
        "company": "Яндекс", "country": "Россия",
        "note": "быстрый внутри РФ, хорошая маршрутизация русских сайтов",
        "servers": [
            {"name": "Основной", "ip": "77.88.8.8", "doh": None},
            {"name": "Безопасный (фильтр)", "ip": "77.88.8.1", "doh": None},
            {"name": "Семейный (фильтр)", "ip": "77.88.8.7", "doh": None},
        ],
    },
    {
        "company": "SkyDNS", "country": "Россия",
        "note": "российский, с фильтрацией",
        "servers": [{"name": "Основной", "ip": "193.58.251.251", "doh": None}],
    },
    {
        "company": "Comss.one", "country": "Россия",
        "note": "помогает с заблокированными доменами",
        "servers": [
            {"name": "Основной", "ip": "83.220.169.155",
             "doh": "https://dns.comss.one/dns-query?name=example.com&type=A"},
        ],
    },
    {
        "company": "SafeDNS", "country": "Россия",
        "note": "контент-фильтрация",
        "servers": [{"name": "Основной", "ip": "195.46.39.39", "doh": None}],
    },
    {
        "company": "Verisign", "country": "США",
        "note": "оператор зон .com/.net, очень быстрый",
        "servers": [{"name": "Основной", "ip": "64.6.64.6", "doh": None}],
    },
    {
        "company": "DNS.SB", "country": "Нидерланды",
        "note": "без логов, DoH/DoT",
        "servers": [
            {"name": "Основной", "ip": "185.222.222.222",
             "doh": "https://doh.sb/dns-query?name=example.com&type=A"},
        ],
    },
    {
        "company": "CleanBrowsing", "country": "США",
        "note": "семейный и защитный фильтры",
        "servers": [{"name": "Основной", "ip": "185.228.168.9", "doh": None}],
    },
    {
        "company": "Level3 / Lumen", "country": "США",
        "note": "классический публичный DNS магистрального провайдера",
        "servers": [{"name": "Основной", "ip": "4.2.2.1", "doh": None}],
    },
    {
        "company": "Mullvad", "country": "Швеция",
        "note": "приватный, без логов",
        "servers": [{"name": "Основной", "ip": "194.242.2.2", "doh": None}],
    },
]


def load_groups():
    """Читает groups.json рядом (можно править, не трогая код). Иначе — встроенный список."""
    path = os.path.join(HERE, "groups.json")
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
        groups = data.get("dns_groups") or []
        if groups:
            return groups
    except Exception:
        pass
    return DEFAULT_GROUPS


DNS_GROUPS = load_groups()

# плоский список с ссылкой на группу
KNOWN_DNS = []
for _g in DNS_GROUPS:
    for _s in _g.get("servers", []):
        if _s.get("skip"):
            continue
        KNOWN_DNS.append({
            "name": "%s · %s" % (_g["company"], _s["name"]),
            "short": _s["name"],
            "company": _g["company"],
            "country": _g.get("country", ""),
            "note": _g.get("note", ""),
            "ip": _s["ip"],
            "doh": _s.get("doh"),
        })


# ============================================================================
# Замер
# ============================================================================

DNS_PORT = 53


def ping_dns_udp(ip, timeout=2.0, qname="example.com"):
    """Настоящий DNS-запрос по UDP:53. Возвращает (ms, None) или (None, ошибка)."""
    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        tid = random.randint(0, 0xFFFF)
        header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
        q = b""
        for part in qname.rstrip(".").split("."):
            q += bytes([len(part)]) + part.encode("idna")
        q += b"\x00" + struct.pack("!HH", 1, 1)
        sock.sendto(header + q, (ip, DNS_PORT))
        data, _ = sock.recvfrom(1024)
        ms = (time.perf_counter() - t0) * 1000.0
        if len(data) >= 2 and struct.unpack("!H", data[:2])[0] != tid:
            return round(ms, 1), "ответ не совпал по ID"
        return round(ms, 1), None
    except socket.timeout:
        return None, "таймаут UDP"
    except Exception as e:
        return None, str(e)[:40]
    finally:
        try:
            sock.close()
        except Exception:
            pass


def ping_doh(url, timeout=2.5):
    """DoH-запрос поверх HTTPS. Возвращает (ms, None) или (None, ошибка)."""
    if not url:
        return None, "DoH не указан"
    t0 = time.perf_counter()
    try:
        req = urllib.request.Request(url, headers={
            "Accept": "application/dns-json",
            "User-Agent": "proxyhop-dns-check/1.1",
        })
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read(256)
        return round((time.perf_counter() - t0) * 1000.0, 1), None
    except Exception as e:
        return None, str(e)[:60]


def benchmark_one(server, timeout=3.0):
    udp_ms, udp_err = ping_dns_udp(server["ip"], timeout=timeout)
    doh_ms = None
    doh_err = None
    if udp_err and server.get("doh"):
        doh_ms, doh_err = ping_doh(server["doh"], timeout=max(2.0, timeout))
    return {
        "name": server["name"],
        "company": server.get("company", ""),
        "country": server.get("country", ""),
        "short": server.get("short", ""),
        "ip": server["ip"],
        "ms": udp_ms,
        "err": udp_err,
        "doh_ms": doh_ms,
        "doh_err": doh_err,
        "best": udp_ms if udp_ms is not None else doh_ms,
    }


def benchmark_all(servers=None, timeout=3.0, workers=64, rounds=1):
    """
    Параллельный замер. Сначала все UDP-запросы в одном пуле, потом — 
    все DoH-запросы для провалившихся в другом. Так задержка не накапливается.
    """
    import concurrent.futures as cf
    servers = servers or KNOWN_DNS
    if not servers:
        return []
    n = len(servers)

    # --- фаза 1: UDP для всех ---
    phase1 = [None] * n

    def udp_job(i, srv):
        phase1[i] = ping_dns_udp(srv["ip"], timeout=timeout)

    with cf.ThreadPoolExecutor(max_workers=min(workers, n)) as ex:
        for f in [ex.submit(udp_job, i, s) for i, s in enumerate(servers)]:
            f.result()

    # --- фаза 2: DoH только для провалившихся, тоже параллельно ---
    failed = [i for i in range(n) if phase1[i][0] is None and servers[i].get("doh")]
    doh_results = {}

    def doh_job(i):
        srv = servers[i]
        doh_results[i] = ping_doh(srv["doh"], timeout=max(2.5, timeout))

    if failed:
        with cf.ThreadPoolExecutor(max_workers=min(32, max(1, len(failed)))) as ex:
            for f in [ex.submit(doh_job, i) for i in failed]:
                f.result()

    # --- сборка ---
    out = []
    for i, srv in enumerate(servers):
        udp_ms, udp_err = phase1[i]
        doh_ms, doh_err = doh_results.get(i, (None, None))
        out.append({
            "name": srv["name"],
            "company": srv.get("company", ""),
            "country": srv.get("country", ""),
            "short": srv.get("short", ""),
            "ip": srv["ip"],
            "ms": udp_ms,
            "err": udp_err,
            "doh_ms": doh_ms,
            "doh_err": doh_err,
            "best": udp_ms if udp_ms is not None else doh_ms,
        })
    return out


def get_my_ip(timeout=4.0):
    """
    Внешний IP и страна пользователя. Использует несколько сервисов по очереди.
    Возвращает {"ip": ..., "country": ..., "city": ...} или None.
    """
    import json as _json
    attempts = [
        ("https://ipinfo.io/json", ("ip", "country", "city")),
        ("https://ipapi.co/json/", ("ip", "country_name", "city")),
        ("http://ip-api.com/json/?fields=status,country,city,query", ("query", "country", "city")),
    ]
    for url, fields in attempts:
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "HaswellProxy/4.0", "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = _json.loads(resp.read().decode("utf-8", "replace"))
            result = {"ip": data.get(fields[0]) or "",
                      "country": data.get(fields[1]) or "",
                      "city": data.get(fields[2]) or ""}
            if result["ip"]:
                return result
        except Exception:
            continue
    return None


def recommend(results):
    """Индекс лучшего по минимальной задержке (или None)."""
    best_i, best_ms = None, None
    for i, r in enumerate(results):
        ms = r.get("best")
        if ms is not None and (best_ms is None or ms < best_ms):
            best_i, best_ms = i, ms
    return best_i


def company_summary(groups, results):
    """Сводит результаты по компаниям: лучший сервер внутри каждой группы."""
    by_company = {}
    for r in results:
        c = r.get("company") or r.get("name")
        if c not in by_company or (r.get("best") is not None and
                                   (by_company[c].get("best") is None or r["best"] < by_company[c]["best"])):
            by_company[c] = r
    rows = []
    for g in groups:
        c = g["company"]
        best = by_company.get(c)
        rows.append({
            "company": c,
            "country": g.get("country", ""),
            "best_ip": best["ip"] if best else None,
            "best_ms": best["best"] if best else None,
            "count": len(g.get("servers", [])),
        })
    rows.sort(key=lambda r: (r["best_ms"] is None, r["best_ms"] or 10 ** 9))
    return rows


if __name__ == "__main__":
    groups = load_groups()
    servers = []
    for g in groups:
        for s in g.get("servers", []):
            if s.get("skip"):
                continue
            servers.append({"name": "%s / %s" % (g["company"], s["name"]), "ip": s["ip"],
                            "doh": s.get("doh"), "company": g["company"]})
    print("Проверяю %d DNS-серверов (%d компаний)…\n" % (len(servers), len(groups)))
    results = benchmark_all(servers, timeout=1.5)
    order = sorted(results, key=lambda r: (r["best"] is None, r["best"] or 99999))
    best = order[0] if order and order[0]["best"] is not None else None

    current = None
    for r in results:
        if r["company"] != current:
            current = r["company"]
            print("\n[%s]" % current)
        star = " *" if best and r["ip"] == best["ip"] else "  "
        ms = ("%6.0f мс" % r["ms"]) if r["ms"] is not None else "  таймаут"
        doh = ("DoH %.0f мс" % r["doh_ms"]) if r["doh_ms"] else ""
        print("%s %-34s %-16s %s  %s" % (star, r["name"], r["ip"], ms, doh))

    print("\n=== Итог по компаниям ===")
    for row in company_summary(groups, results):
        ms = "%.0f мс" % row["best_ms"] if row["best_ms"] is not None else "не отвечает"
        print("  %-18s %-12s %s (%s)" % (row["company"], row["country"], ms, row["best_ip"] or "—"))
