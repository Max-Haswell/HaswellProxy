#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
geoip.py — определение страны сервера по IP или домену.

Несколько бесплатных сервисов по очереди (ip-api.com, ipwho.is, ipapi.co,
ipinfo.io): у разных провайдеров и в разных сетях доступен свой. Кэширование
навсегда, неудачные попытки — на 10 минут, чтобы интерфейс не ждал таймаут
на каждой перерисовке. Без внешних зависимостей.
"""

import json
import socket
import threading
import time
import urllib.request

_cache = {}
_failed = {}
_lock = threading.Lock()

FAIL_TTL = 600.0          # сколько не дёргать сервисы после неудачи, сек
UA = {"User-Agent": "HaswellProxy/4.0"}


def _get_json(url, timeout):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def _from_ip_api(ip, timeout):
    data = _get_json("http://ip-api.com/json/%s?fields=status,country,countryCode,"
                     "city,org&lang=ru" % ip, timeout)
    if data.get("status") != "success":
        return None
    return {"country": data.get("country") or "", "code": data.get("countryCode") or "",
            "city": data.get("city") or "", "org": data.get("org") or "",
            "source": "ip-api"}


def _from_ipwho(ip, timeout):
    data = _get_json("https://ipwho.is/%s?lang=ru" % ip, timeout)
    if not data.get("success"):
        return None
    conn = data.get("connection") or {}
    return {"country": data.get("country") or "", "code": data.get("country_code") or "",
            "city": data.get("city") or "", "org": conn.get("org") or "",
            "source": "ipwho.is"}


def _from_ipapi_co(ip, timeout):
    data = _get_json("https://ipapi.co/%s/json/" % ip, timeout)
    if data.get("error"):
        return None
    return {"country": data.get("country_name") or "", "code": data.get("country_code") or "",
            "city": data.get("city") or "", "org": data.get("org") or "",
            "source": "ipapi.co"}


def _from_ipinfo(ip, timeout):
    data = _get_json("https://ipinfo.io/%s/json" % ip, timeout)
    if not data.get("country"):
        return None
    return {"country": "", "code": data.get("country") or "",
            "city": data.get("city") or "", "org": data.get("org") or "",
            "source": "ipinfo.io"}


PROVIDERS = (_from_ip_api, _from_ipwho, _from_ipapi_co, _from_ipinfo)


def _fetch(ip, timeout=3.0):
    """Первый ответивший сервис. Возвращает dict или None."""
    for provider in PROVIDERS:
        try:
            got = provider(ip, timeout)
        except Exception:
            continue
        if got and (got.get("code") or got.get("country")):
            return got
    return None


def resolve(host):
    """Домен → IP (для геолокации серверов, заданных именем)."""
    host = (host or "").strip()
    if not host:
        return ""
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, host)
        return host
    except OSError:
        pass
    try:
        return socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
    except Exception:
        return ""


def lookup(ip, timeout=3.0):
    """
    Страна по IP или домену. Возвращает dict {country, code, city, org} или {}.
    """
    host = (ip or "").strip()
    if not host:
        return {}
    with _lock:
        if host in _cache:
            return _cache[host]
        failed_at = _failed.get(host)
        if failed_at and time.time() - failed_at < FAIL_TTL:
            return {}

    addr = resolve(host)
    if not addr:
        with _lock:
            _failed[host] = time.time()
        return {}

    data = _fetch(addr, timeout) or {}
    with _lock:
        if data:
            _cache[host] = data
            if addr != host:
                _cache[addr] = data
        else:
            _failed[host] = time.time()
    return data


def lookup_many(ips, timeout=3.0):
    """Параллельное определение.dict {ip: geo}."""
    import concurrent.futures as cf
    uniq = list(dict.fromkeys([ip for ip in ips if ip]))
    result = {}
    if not uniq:
        return result
    with cf.ThreadPoolExecutor(max_workers=min(16, len(uniq))) as ex:
        futs = {ex.submit(lookup, ip, timeout): ip for ip in uniq}
        for f in cf.as_completed(futs):
            ip = futs[f]
            try:
                result[ip] = f.result()
            except Exception:
                result[ip] = {}
    return result


def flag_emoji(code):
    """DE → 🇩🇪 (для красоты в таблице)."""
    if not code or len(code) != 2:
        return ""
    return chr(0x1F1E6 + ord(code[0].upper()) - 65) + chr(0x1F1E6 + ord(code[1].upper()) - 65)


if __name__ == "__main__":
    import sys
    ips = sys.argv[1:] or ["8.8.8.8", "77.88.8.8"]
    for ip in ips:
        g = lookup(ip)
        print(ip, "→", flag_emoji(g.get("code", "")), g.get("country") or g.get("code") or "не определено",
              "·", g.get("city") or "", "·", g.get("source") or "")
