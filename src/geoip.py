#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
geoip.py — определение страны сервера по IP.

Использует бесплатные GeoIP API (ip-api.com, потом ipinfo.io) с кэшированием.
Без внешних зависимостей. Если интернета нет — возвращает пусто, без ошибок.
"""

import json
import socket
import threading
import time
import urllib.request

_cache = {}
_locks = {}
_lock = threading.Lock()


def _fetch(ip, timeout=3.0):
    """Запрос к ip-api.com. Возвращает (country_ru, code, city) или None."""
    try:
        url = "http://ip-api.com/json/%s?fields=status,country,countryCode,city,org&lang=ru" % ip
        req = urllib.request.Request(url, headers={"User-Agent": "HaswellProxy/4.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        if data.get("status") == "success":
            return {
                "country": data.get("country") or "",
                "code": data.get("countryCode") or "",
                "city": data.get("city") or "",
                "org": data.get("org") or "",
            }
    except Exception:
        pass
    return None


def lookup(ip, timeout=3.0):
    """
    Страна по IP. Возвращает dict со странами или пустой dict.
    Кэшируется навсегда в пределах процесса.
    """
    if not ip:
        return {}
    with _lock:
        if ip in _cache:
            return _cache[ip]
    try:
        socket.inet_aton(ip)  # IPv4 проверка
    except OSError:
        try:
            socket.inet_pton(socket.AF_INET6, ip)
        except OSError:
            return {}

    data = _fetch(ip, timeout) or {}
    with _lock:
        _cache[ip] = data
    return data


def lookup_many(ips, timeout=3.0):
    """Параллельное определение. Возвращает dict {ip: geo}."""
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
        print(ip, "→", flag_emoji(g.get("code", "")), g.get("country") or "не определено",
              "·", g.get("city") or "")
