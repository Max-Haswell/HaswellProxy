#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
amnezia_lookup.py — ручное добавление сервера Amnezia по IP/домену.

Зачем: пользователь часто знает только ключ/IP сервера из Amnezia, а файла
конфига нет. Модуль принимает «37.235.244.229», «37.235.244.229:51820»,
«user@host», «vpn://...» и возвращает запись сервера с корректным портом
и протоколом.
"""

import re
import socket
import base64
import json
import zlib

# Порт по умолчанию для каждого протокола
PROTO_PORTS = {
    "amneziawg": 51820,
    "wireguard": 51820,
    "openvpn": 1194,
    "xray": 443,
    "cloak": 443,
    "shadowsocks": 8388,
    "mtproto": 443,
    "?": 443,
}

RE_PROTO = re.compile(r"^(awg|amneziawg|wg|wireguard|ovpn|openvpn|xray|vless|vmess|reality|cloak|ss|shadowsocks|mtproto)$", re.I)


def parse_server_input(text):
    """
    Разбирает строку ввода. Возвращает dict {host, port, proto, label} или
    бросает ValueError с понятным текстом.

    Примеры:
      "37.235.244.229"                 → host=37.235.244.229, port=443, proto="?"
      "37.235.244.229:51820"           → port=51820
      "37.235.244.229:51820:awg"       → proto=amneziawg
      "user@example.com:443:xray"      → host=example.com
      "awg 37.235.244.229:51820"       → proto=amneziawg
      "vpn://..."                      → декодируется (через amnezia_finder)
    """
    text = (text or "").strip()
    if not text:
        raise ValueError("пустой ввод")

    if text.startswith("vpn://"):
        try:
            import importlib.util
            import os
            p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "amnezia_finder.py")
            spec = importlib.util.spec_from_file_location("haswell_amf", p)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            conf = m.decode_amnezia_uri(text)
            servers = m.amnezia_servers_from_conf(conf)
            if servers:
                return servers[0]
        except Exception as e:
            raise ValueError("vpn:// не декодировался: %s" % e)
        raise ValueError("в vpn:// не нашлось ни одного сервера")

    proto = "?"
    parts = text.replace(",", " ").split()
    # формат "proto host:port"
    if len(parts) == 2 and RE_PROTO.match(parts[0]):
        proto = _norm_proto(parts[0])
        text = parts[1]
    else:
        text = parts[0]

    # формат host:port:proto
    if text.count(":") == 2:
        host, port_s, maybe_proto = text.rsplit(":", 2) if False else text.split(":", 2)
        if port_s.isdigit() and RE_PROTO.match(maybe_proto or ""):
            proto = _norm_proto(maybe_proto)
            text = "%s:%s" % (host, port_s)
        else:
            raise ValueError("не понял формат. Примеры: 37.235.244.229:51820:awg или awg 37.235.244.229")

    # user@host
    if "@" in text:
        text = text.split("@", 1)[1]

    host, port = text, None
    if ":" in text:
        h, p = text.rsplit(":", 1)
        if p.isdigit():
            host, port = h, int(p)
        else:
            raise ValueError("порт должен быть числом: %s" % p)

    host = host.strip().strip("[]")
    if not host:
        raise ValueError("пустой адрес")
    # допустим только IP или домен
    if not _valid_host(host):
        raise ValueError("«%s» не похоже на IP или домен" % host)

    if port is None:
        port = PROTO_PORTS.get(proto if proto != "?" else "?", 443)
    if not (1 <= port <= 65535):
        raise ValueError("порт вне диапазона: %d" % port)

    label = "%s · %s" % (host, proto if proto != "?" else "авто")
    return {"host": host, "port": port, "proto": proto,
            "label": label, "socks_port": 1080, "enabled": True}


def _norm_proto(p):
    p = (p or "").lower()
    return {"awg": "amneziawg", "wg": "wireguard", "ovpn": "openvpn",
            "vless": "xray", "vmess": "xray", "reality": "xray",
            "ss": "shadowsocks"}.get(p, p)


def _valid_host(h):
    try:
        socket.inet_aton(h)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, h)
        return True
    except OSError:
        pass
    # домен
    return bool(re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
                         r"(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+$", h))


# ============================================================================
# ПИНГ ДЛЯ UDP-ПРОТОКОЛОВ
# ============================================================================

RE_PING_MS = re.compile(
    r"(?:time|время|temps|tiempo|zeit|aika)\s*[=<]\s*(\d+(?:[.,]\d+)?)\s*(?:ms|мс)",
    re.I)


def parse_ping_ms(text):
    """
    «Ответ от 1.2.3.4: число байт=32 время=42мс TTL=51» → 42.0 (или None).

    Нужен, чтобы одинаково понимать английский и русский вывод ping.
    """
    m = RE_PING_MS.search(text or "")
    if not m:
        return None
    try:
        return float(m.group(1).replace(",", "."))
    except ValueError:
        return None


def icmp_ping(host, timeout=1.5):
    """
    Пинг хоста системной утилитой ping (ICMP). Возвращает (ms, err).

    Зачем: у AmneziaWG/WireGuard порт UDP (51820, 5375…), и TCP-проверка
    «порт закрыт» врёт по определению. ICMP показывает, жив ли сервер.
    """
    import os
    import subprocess
    if not host:
        return None, "нет адреса"
    wait = max(1, int(round(timeout)))
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(wait * 1000), host]
    else:
        cmd = ["ping", "-c", "1", "-W", str(wait), host]
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             timeout=wait + 4)
    except Exception:
        return None, "ping недоступен"
    raw = (res.stdout or b"") + (res.stderr or b"")
    text = raw.decode("cp866" if os.name == "nt" else "utf-8", "replace")
    ms = parse_ping_ms(text)
    if ms is not None:
        return ms, None
    if "ttl" in text.lower():
        return 0.0, None
    return None, "нет ответа на ICMP"


# Порты, которые обычно открыты на VPS: по ним можно оценить задержку,
# когда ICMP на сервере закрыт (а порт AmneziaWG — UDP, его TCP не проверить).
TCP_PROBE_PORTS = (443, 80, 22, 8443, 2053)


def tcp_ping_port(host, port, timeout=1.5):
    """Время TCP-соединения до порта в миллисекундах или None."""
    import socket
    import time
    t0 = time.perf_counter()
    sock = None
    try:
        sock = socket.create_connection((host, int(port)), timeout=timeout)
        return (time.perf_counter() - t0) * 1000
    except OSError:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def probe_host_ports(host, ports=None, timeout=1.5):
    """
    Оценка задержки до сервера по открытым TCP-портам.

    Возвращает (ms, port) лучшего ответа или (None, None). Нужна для
    AmneziaWG/WireGuard: их порт UDP, ICMP часто закрыт, а цифра в колонке
    «Пинг» всё равно нужна, чтобы выбирать сервер.
    """
    best = (None, None)
    for port in (ports or TCP_PROBE_PORTS):
        ms = tcp_ping_port(host, port, timeout=timeout)
        if ms is None:
            continue
        if best[0] is None or ms < best[0]:
            best = (ms, port)
    return best
