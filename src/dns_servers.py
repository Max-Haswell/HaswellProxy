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
import ipaddress
import json
import os
import re
import subprocess
import http.client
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
            "kind": _s.get("kind", ""),
            "ip": _s["ip"],
            "doh": _s.get("doh"),
            "dot": _s.get("dot"),
            "company_note": _g.get("note", ""),
        })


# ============================================================================
# Замер
# ============================================================================

DNS_PORT = 53

# Имя, по которому гоняем запрос. Популярное — значит после первого запроса
# сервер держит ответ в кэше, и замер показывает сеть, а не рекурсию.
PROBE_NAME = "example.com"

# Сколько запросов на сервер делаем (первый прогревает кэш, остальные — чистый RTT).
DEFAULT_ROUNDS = 5


def build_query(qname, qtype=1, tid=None):
    """Собирает DNS-запрос в wire-формате. Возвращает (id, bytes)."""
    if tid is None:
        tid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    q = b""
    for part in qname.rstrip(".").split("."):
        q += bytes([len(part)]) + part.encode("idna")
    q += b"\x00" + struct.pack("!HH", qtype, 1)
    return tid, header + q


def probe_udp_once(ip, qname=PROBE_NAME, timeout=1.5):
    """
    Один DNS-запрос по UDP:53. Возвращает (ms, ошибка).

    Сокет именно connect()-нутый: тогда ICMP «порт недоступен» приходит как
    ошибка сразу, а не висит до таймаута.
    """
    sock = None
    try:
        tid, msg = build_query(qname)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.connect((ip, DNS_PORT))
        t0 = time.perf_counter()
        sock.send(msg)
        while True:
            data = sock.recv(2048)
            if len(data) >= 2 and struct.unpack("!H", data[:2])[0] == tid:
                break
            # чужой ответ (или мусор) — ждём свой
        return round((time.perf_counter() - t0) * 1000.0, 1), None
    except socket.timeout:
        return None, "нет ответа UDP"
    except ConnectionRefusedError:
        return None, "UDP закрыт"
    except OSError as e:
        return None, (e.strerror or "сеть недоступна")[:40]
    except Exception as e:
        return None, str(e)[:40]
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def measure_udp(ip, timeout=1.5, rounds=DEFAULT_ROUNDS, qname=PROBE_NAME):
    """
    Замер UDP: несколько запросов подряд, первый — прогрев кэша.

    Возвращает (ms, ошибка, samples):
      ms — минимум по «прогретым» запросам (это и есть честный RTT),
      samples — все удачные замеры, чтобы было видно разброс.
    """
    samples = []
    last_err = None
    for i in range(max(1, rounds)):
        ms, err = probe_udp_once(ip, qname=qname, timeout=timeout)
        if ms is None:
            last_err = err
            # первый запрос мог потеряться — остальные попытки всё равно делаем
            continue
        samples.append(ms)

    if not samples:
        return None, last_err or "нет ответа UDP", []

    # Первый ответ мог быть «холодным» (сервер шёл к корневым за ответом).
    warm = samples[1:] if len(samples) > 1 else samples
    return round(min(warm), 1), None, samples


def ping_dns_udp(ip, timeout=2.0, qname=PROBE_NAME):
    """Совместимость со старым кодом: один замер UDP."""
    ms, err, _ = measure_udp(ip, timeout=timeout, rounds=1, qname=qname)
    return ms, err


def ping_dns_tcp(ip, timeout=2.0):
    """
    Пинг по TCP:53 — то же, что показывает ping в консоли (задержка сети),
    но не требует прав администратора, как ICMP.
    """
    t0 = time.perf_counter()
    sock = None
    try:
        sock = socket.create_connection((ip, DNS_PORT), timeout=timeout)
        return round((time.perf_counter() - t0) * 1000.0, 1), None
    except socket.timeout:
        return None, "TCP закрыт/таймаут"
    except ConnectionRefusedError:
        return None, "TCP закрыт"
    except OSError as e:
        return None, (e.strerror or "сеть недоступна")[:40]
    except Exception as e:
        return None, str(e)[:40]
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _doh_conn(url, timeout):
    """HTTPSConnection на нужный хост, путь и заголовки для DoH-запроса."""
    import base64
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    path = parts.path or "/dns-query"
    headers = {"User-Agent": "HaswellProxy/4.2", "Connection": "keep-alive"}

    if parts.query:
        # JSON-API: адрес уже содержит name=...&type=...
        full_path = path + "?" + parts.query
        headers["Accept"] = "application/dns-json"
    else:
        # RFC 8484: DNS-сообщение в base64url
        _, msg = build_query(PROBE_NAME)
        token = base64.urlsafe_b64encode(msg).decode("ascii").rstrip("=")
        full_path = path + "?dns=" + token
        headers["Accept"] = "application/dns-message"

    conn = http.client.HTTPSConnection(parts.netloc, timeout=timeout)
    return conn, full_path, headers


def ping_doh(url, timeout=2.5, rounds=2):
    """
    DoH-запрос поверх HTTPS. Первый запрос включает TLS-рукопожатие,
    поэтому в замер идёт второй (соединение уже открыто) — иначе цифра
    выглядит в разы хуже реальной.

    Возвращает (ms, ошибка).
    """
    if not url:
        return None, "DoH не указан"

    conn = None
    samples = []
    last_err = None
    try:
        conn, full_path, headers = _doh_conn(url, timeout)
        for i in range(max(2, rounds)):
            t0 = time.perf_counter()
            conn.request("GET", full_path, headers=headers)
            resp = conn.getresponse()
            resp.read(512)
            if resp.status != 200:
                return None, "DoH HTTP %d" % resp.status
            samples.append(round((time.perf_counter() - t0) * 1000.0, 1))
        return round(min(samples), 1), None
    except Exception as e:
        last_err = str(e)[:60]
        return None, last_err
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def measure_server(server, timeout=1.5, rounds=DEFAULT_ROUNDS, check_doh=True):
    """Полный замер одного сервера: UDP (min), TCP-пинг, при нужде DoH."""
    udp_ms, udp_err, samples = measure_udp(server["ip"], timeout=timeout, rounds=rounds)
    tcp_ms, tcp_err = ping_dns_tcp(server["ip"], timeout=max(1.0, timeout))

    doh_ms = None
    doh_err = None
    want_doh = check_doh or udp_ms is None
    if want_doh and server.get("doh"):
        doh_ms, doh_err = ping_doh(server["doh"], timeout=max(2.5, timeout))

    best = udp_ms
    if best is None:
        best = tcp_ms
    if best is None:
        best = doh_ms

    err = udp_err
    if err is None and udp_ms is None:
        err = tcp_err or doh_err

    # Сколько запросов из rounds остались без ответа — это и есть потери.
    rounds = max(1, rounds)
    loss = int(round(100.0 * (rounds - len(samples)) / rounds))

    return {
        "name": server.get("name", ""),
        "company": server.get("company", ""),
        "country": server.get("country", ""),
        "short": server.get("short", ""),
        "kind": server.get("kind", ""),
        "dot": server.get("dot"),
        "doh_url": server.get("doh"),
        "ip": server["ip"],
        "ms": udp_ms,
        "err": err,
        "samples": samples,
        "loss": loss,
        "tcp_ms": tcp_ms,
        "tcp_err": tcp_err,
        "doh_ms": doh_ms,
        "doh_err": doh_err,
        "best": best,
    }


def benchmark_all(servers=None, timeout=1.5, workers=12,
                  check_doh=True, rounds=DEFAULT_ROUNDS):
    """
    Параллельный замер всех серверов.

    check_doh=True — мерить DoH у всех (медленнее, зато видно, кто вообще жив
    при заблокированном UDP). False — только у тех, у кого UDP не ответил.
    """
    servers = servers or KNOWN_DNS
    if not servers:
        return []

    n = len(servers)
    out = [None] * n

    def job(i):
        try:
            out[i] = measure_server(servers[i], timeout=timeout,
                                    rounds=rounds, check_doh=check_doh)
        except Exception as e:  # один сломанный сервер не должен ронять всё
            srv = servers[i]
            out[i] = {
                "name": srv.get("name", ""), "company": srv.get("company", ""),
                "country": srv.get("country", ""), "short": srv.get("short", ""),
                "kind": srv.get("kind", ""), "dot": srv.get("dot"),
                "doh_url": srv.get("doh"), "ip": srv["ip"], "ms": None, "err": str(e)[:40], "samples": [],
                "tcp_ms": None, "tcp_err": None, "doh_ms": None, "doh_err": None,
                "best": None,
            }

    # Не заваливаем сеть пачкой: 12 потоков достаточно и не рвёт NAT.
    with cf.ThreadPoolExecutor(max_workers=max(1, min(workers, n))) as ex:
        list(ex.map(job, range(n)))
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


# ---------------------------------------------------------------------------
# DNS, который сейчас настроен на этом компьютере
# ---------------------------------------------------------------------------

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _valid_ip(value):
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def parse_ipconfig_dns(text):
    """
    Достаёт DNS-серверы из вывода `ipconfig /all` (русского или английского).

    Строка вида «DNS-серверы . . . : 1.1.1.1», а дополнительные адреса идут
    на следующих строках без подписи, с отступом.
    """
    found = []

    def add(value):
        ip = _valid_ip(value)
        if ip and ip not in found:
            found.append(ip)

    collecting = False
    for line in text.splitlines():
        head, sep, tail = line.partition(":")
        is_dns_label = sep and "dns" in head.lower()
        if is_dns_label:
            collecting = True
            for ip in _IPV4_RE.findall(tail):
                add(ip)
            continue
        if collecting:
            stripped = line.strip()
            # строки-продолжения: только адреса, без слов
            if stripped and all(ch.isdigit() or ch in ". " for ch in stripped):
                for ip in _IPV4_RE.findall(stripped):
                    add(ip)
                continue
            collecting = False
    return found


def parse_resolv_conf(text):
    """DNS из /etc/resolv.conf (Linux, macOS)."""
    found = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].lower() == "nameserver":
            ip = _valid_ip(parts[1])
            if ip and ip not in found:
                found.append(ip)
    return found


def system_dns_servers():
    """Какие DNS-серверы сейчас прописаны на компьютере (список IP)."""
    if os.name == "nt":
        try:
            raw = subprocess.run(["ipconfig", "/all"], capture_output=True,
                                 timeout=15).stdout
        except Exception:
            return []
        for enc in ("cp866", "cp1251", "utf-8", "latin-1"):
            try:
                servers = parse_ipconfig_dns(raw.decode(enc, "replace"))
            except Exception:
                continue
            if servers:
                return servers
        return []

    for path in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                servers = parse_resolv_conf(f.read())
        except OSError:
            continue
        if servers:
            return servers
    return []


_HTTP_UA = {"User-Agent": "HaswellProxy/5 (+https://github.com/Max-Haswell/HaswellProxy)"}
_provider_cache = {}


def is_private_ip(ip):
    """Адрес из домашней сети (роутер, 192.168.x.x) — за ним прячется настоящий DNS."""
    try:
        return ipaddress.ip_address(str(ip)).is_private
    except ValueError:
        return False


def ip_provider(ip, timeout=4.0):
    """
    Провайдер и AS по IP: ip-api.com, при отказе — ipinfo.io.
    Возвращает {"isp", "as", "country", "code"} — что удалось узнать.
    """
    ip = (ip or "").strip()
    if not ip:
        return {}
    if ip in _provider_cache:
        return _provider_cache[ip]

    info = {}
    try:
        url = ("http://ip-api.com/json/%s?"
               "fields=status,country,countryCode,isp,org,as&lang=ru" % ip)
        req = urllib.request.Request(url, headers=_HTTP_UA)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        if data.get("status") == "success":
            info = {
                "isp": data.get("isp") or data.get("org") or "",
                "as": data.get("as") or "",
                "country": data.get("country") or "",
                "code": data.get("countryCode") or "",
            }
    except Exception:
        info = {}

    if not info.get("isp"):
        try:
            req = urllib.request.Request("https://ipinfo.io/%s/json" % ip, headers=_HTTP_UA)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            org = data.get("org") or ""
            asn, _, name = org.partition(" ")
            info = {"isp": name or org, "as": asn if asn.upper().startswith("AS") else "",
                    "country": "", "code": data.get("country") or ""}
        except Exception:
            info = {}

    _provider_cache[ip] = info
    return info


def _skip_dns_name(data, i):
    """Пропускает имя в DNS-пакете (с учётом сжатия) и возвращает новую позицию."""
    while i < len(data):
        length = data[i]
        if length == 0:
            return i + 1
        if length & 0xC0 == 0xC0:
            return i + 2
        i += 1 + length
    return i


def parse_a_records(data):
    """Все IPv4 из ответа DNS (раздел Answer)."""
    if not data or len(data) < 12:
        return []
    qdcount, ancount = struct.unpack("!HH", data[4:8])
    i = 12
    for _ in range(qdcount):
        i = _skip_dns_name(data, i) + 4
    found = []
    for _ in range(ancount):
        i = _skip_dns_name(data, i)
        if i + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[i:i + 10])
        i += 10
        rdata = data[i:i + rdlen]
        i += rdlen
        if rtype == 1 and rdlen == 4:
            found.append(socket.inet_ntoa(rdata))
    return found


def _ask_resolver(server, qname, timeout=3.0):
    """Спрашивает DNS-сервер системы, какой адрес у qname (через него видно резолвер)."""
    tid, query = build_query(qname, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (server, DNS_PORT))
        data, _addr = sock.recvfrom(4096)
    except OSError:
        return ""
    finally:
        sock.close()
    if len(data) < 12 or struct.unpack("!H", data[:2])[0] != tid:
        return ""
    for ip in parse_a_records(data):
        if not is_private_ip(ip):
            return ip
    return ""


def detect_resolver(timeout=3.0):
    """
    Настоящий DNS-сервер провайдера.

    Хитрость: спрашиваем у системного DNS имя `whoami.akamai.net` — Akamai отвечает
    адресом того резолвера, который к нему пришёл. Так за домашним роутером виден
    именно DNS провайдера, а не 192.168.x.x. Резерв — сервис edns.ip-api.com.
    """
    servers = system_dns_servers()
    for name in ("whoami.akamai.net", "whoami.ds.akahelp.net"):
        for server in servers:
            ip = _ask_resolver(server, name, timeout)
            if ip:
                return {"ip": ip, "via": name}

    # резерв: HTTP-сервис, который тоже видит адрес резолвера
    try:
        req = urllib.request.Request("https://edns.ip-api.com/json", headers=_HTTP_UA)
        with urllib.request.urlopen(req, timeout=max(timeout, 4.0)) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        ip = ((data.get("dns") or {}).get("ip") or "").strip()
        if ip:
            return {"ip": ip, "via": "edns.ip-api.com"}
    except Exception:
        pass
    return None


def _latency(ip, timeout=1.2, rounds=4):
    """Задержка и потери до конкретного DNS: настоящие запросы плюс TCP:53."""
    ms = tcp_ms = None
    loss = None
    try:
        ms, _err, samples = measure_udp(ip, timeout=timeout, rounds=rounds)
        loss = int(round(100.0 * (rounds - len(samples or [])) / max(1, rounds)))
    except Exception:
        pass
    try:
        tcp_ms, _err = ping_dns_tcp(ip, timeout=timeout)
    except Exception:
        pass
    return ms, tcp_ms, loss


def dns_report(timeout=1.2, deep=True):
    """
    Что реально происходит с DNS на этом компьютере.

    local    — что прописано в системе (обычно адрес роутера);
    resolver — DNS провайдера, который отвечает на запросы (виден из интернета);
    isp      — провайдер интернета по внешнему IP.
    """
    report = {"local": [], "resolver": None, "isp": None}

    for row in check_system_dns(timeout=timeout):
        row["private"] = is_private_ip(row["ip"])
        report["local"].append(row)

    if not deep:
        return report

    resolver = detect_resolver()
    if resolver:
        if not is_private_ip(resolver["ip"]):
            ms, tcp_ms, loss = _latency(resolver["ip"], timeout=timeout)
            resolver["ms"] = ms
            resolver["tcp_ms"] = tcp_ms
            resolver["loss"] = loss
            resolver["provider"] = ip_provider(resolver["ip"])
        else:
            resolver["ms"] = resolver["tcp_ms"] = resolver["loss"] = None
            resolver["provider"] = {}
        report["resolver"] = resolver

    try:
        my_ip = get_my_ip(timeout=4.0)
    except Exception:
        my_ip = ""
    if my_ip:
        report["isp"] = {"ip": my_ip, "provider": ip_provider(my_ip)}
    return report


def dns_report_lines(report):
    """Строки для интерфейса: система, DNS провайдера, провайдер интернета."""
    report = report or {}
    lines = []

    local = report.get("local") or []
    if local:
        parts = []
        for r in local:
            text = r.get("ip") or "?"
            if r.get("private"):
                text += " (роутер/локальный)"
            if r.get("ms") is not None:
                text += " — DNS %.0f мс" % r["ms"]
            elif r.get("tcp_ms") is not None:
                text += " — пинг %.0f мс" % r["tcp_ms"]
            else:
                text += " — нет ответа"
            if r.get("loss"):
                text += ", потери %d%%" % r["loss"]
            parts.append(text)
        lines.append("В системе прописано: " + "; ".join(parts))
    else:
        lines.append("В системе прописано: не удалось определить")

    resolver = report.get("resolver")
    if resolver:
        text = "DNS провайдера: %s" % resolver.get("ip")
        if resolver.get("ms") is not None:
            text += " — DNS %.0f мс" % resolver["ms"]
        elif resolver.get("tcp_ms") is not None:
            text += " — пинг %.0f мс" % resolver["tcp_ms"]
        if resolver.get("loss"):
            text += ", потери %d%%" % resolver["loss"]
        prov = resolver.get("provider") or {}
        if prov.get("isp"):
            text += " · " + prov["isp"]
        if prov.get("as"):
            text += " (%s)" % prov["as"]
        lines.append(text)
    else:
        lines.append("DNS провайдера: не удалось определить (сервис проверки не ответил)")

    isp = report.get("isp")
    if isp:
        prov = isp.get("provider") or {}
        text = "Провайдер интернета: " + (prov.get("isp") or "не определён")
        if prov.get("as"):
            text += " (%s)" % prov["as"]
        text += " · ваш IP " + str(isp.get("ip") or "?")
        lines.append(text)
    return lines


def check_system_dns(timeout=1.2):
    """
    DNS этого компьютера + задержка до каждого: настоящий запрос и TCP:53.
    Возвращает [{"ip", "ms", "tcp_ms", "err"}].
    """
    rows = []
    for ip in system_dns_servers():
        row = {"ip": ip, "ms": None, "tcp_ms": None, "err": ""}
        is_v4 = _IPV4_RE.fullmatch(ip) is not None
        if is_v4:
            try:
                ms, err, _samples = measure_udp(ip, timeout=timeout, rounds=2)
                row["ms"] = ms
                row["err"] = err or ""
            except Exception as e:
                row["err"] = str(e)[:60]
            try:
                tcp_ms, tcp_err = ping_dns_tcp(ip, timeout=timeout)
                row["tcp_ms"] = tcp_ms
                if tcp_err and not row["err"]:
                    row["err"] = tcp_err
            except Exception:
                pass
        else:
            row["err"] = "IPv6 — замер только по IPv4"
        rows.append(row)
    return rows


# Сколько «стоит» один потерянный запрос: клиент ждёт таймаут и повторяет.
LOSS_PENALTY_MS = 1000.0


def reliability_score(result):
    """
    Цена сервера с учётом стабильности, в миллисекундах ожидания.

    Потеря каждого N-го запроса — это таймаут и повтор, поэтому 25% потерь
    при пинге 5 мс на практике дороже стабильных 38 мс: 5 + 0.25 * 1000 = 255 мс.
    Так «быстрый, но дырявый» DNS провайдера не вытесняет честный Quad9.
    """
    ms = result.get("best")
    if ms is None:
        return None
    loss = result.get("loss") or 0
    return ms + (loss / 100.0) * LOSS_PENALTY_MS


def recommend(results):
    """Индекс лучшего: минимальная задержка с поправкой на потери (или None)."""
    best_i, best_score = None, None
    for i, r in enumerate(results):
        score = reliability_score(r)
        if score is not None and (best_score is None or score < best_score):
            best_i, best_score = i, score
    return best_i


def ping_key(result):
    """Ключ сортировки: сначала ответившие, затем по надёжности (время + потери)."""
    score = reliability_score(result)
    return (score is None, score if score is not None else 10 ** 9)


def group_by_company(results):
    """Результаты по компаниям: (порядок появления, {компания: [индексы]})."""
    order, by_company = [], {}
    for i, r in enumerate(results):
        company = r.get("company") or r.get("name")
        if company not in by_company:
            by_company[company] = []
            order.append(company)
        by_company[company].append(i)
    return order, by_company


def order_companies(results, mode="ping"):
    """
    Компании для таблицы DNS.

    mode="ping" — сверху компании с самым низким пингом (молчащие — в конце),
    иначе — исходный порядок списка. Возвращает (порядок, {компания: [индексы]}).
    """
    order, by_company = group_by_company(results)
    if mode != "ping":
        return order, by_company

    def company_key(company):
        best = min(ping_key(results[i]) for i in by_company[company])
        return (best[0], best[1], str(company).lower())

    return sorted(order, key=company_key), by_company


def order_servers(results, indexes, mode="ping"):
    """Серверы внутри компании: по пингу или как в списке."""
    if mode != "ping":
        return list(indexes)
    return sorted(indexes, key=lambda i: ping_key(results[i]))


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
        udp = ("UDP %5.0f" % r["ms"]) if r["ms"] is not None else "UDP     —"
        tcp = ("TCP %5.0f" % r["tcp_ms"]) if r.get("tcp_ms") is not None else "TCP     —"
        doh = ("DoH %5.0f" % r["doh_ms"]) if r.get("doh_ms") else ""
        print("%s %-34s %-16s %s  %s  %s" % (star, r["name"], r["ip"], udp, tcp, doh))

    print("\n=== Итог по компаниям ===")
    for row in company_summary(groups, results):
        ms = "%.0f мс" % row["best_ms"] if row["best_ms"] is not None else "не отвечает"
        print("  %-18s %-12s %s (%s)" % (row["company"], row["country"], ms, row["best_ip"] or "—"))
