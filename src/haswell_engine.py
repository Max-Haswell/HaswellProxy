#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HaswellProxy 4.0 — одна программа: умный маршрут для каждого сайта.

Что умеет САМА, без zapret и без VPN:
  1. ОБХОД DPI-замедления: перехватывает TLS-рукопожатие и режет его на куски
     (split по SNI, split2, пересборка TLS-записи) — фильтр провайдера не может
     прочитать имя сайта и не замедляет соединение. Как ByeDPI, только в одном
     процессе и умнее: сама подбирает рабочую стратегию под домен.
  2. ПРОКСИ-ФОЛБЭК: если по имени режут наглухо или сайт закрыт по IP/региону —
     пускает домен через лучший по пингу прокси из твоего пула, с failover.
  3. НАПРЯМУЮ, когда можно: если сайт нормально открывается напрямую (или уже
     пробит одним из способов) — трафик идёт без всякой магии. Это запоминается
     и периодически перепроверяется: ограничение сняли → программа вернёт путь.

Зависимости: только стандартная библиотека Python 3.8+.
Запуск:      python HaswellProxy.py   (на Windows — двойной клик по start.bat)

Логика одного соединения (всё автоматически):
  CONNECT youtube.com:443
    ├─ есть свежая память по домену? → идём запомненным маршрутом
    └─ нет / протухла → «турнир»:
         clean direct (быстро?)  →  split_sni  →  split2  →  tlsrec  →  split1
         → прокси #1 по пингу → прокси #2 → …
       победил чистый прямой и он не медленный → маршрут "direct"
       победила фрагментация → маршрут "dpi:<стратегия>"
       победил прокси → маршрут "proxy:<метка>"
       проиграли все → понятная страница-объяснение + негативный кэш

Честные ограничения (readme.md):
  - фрагментация (userspace) работает не на 100% провайдеров; если у тебя режут
    так, что не помогает ни одна стратегия — включи дополнительно zapret
    (программа с ним не конфликтует: увидит, что прямой путь работает, и перестанет
    вмешиваться);
  - fake/ttl и desync на уровне драйвера (как в zapret) сюда сознательно не
    встроены: это требует прав администратора и установки драйвера WinDivert.
"""

import argparse
import asyncio
import base64
import json
import os
import random
import socket
import ssl
import statistics
import sys
import time
import urllib.parse

PY38 = sys.version_info >= (3, 8)
if not PY38:
    print("Нужен Python 3.8 или новее: https://www.python.org/downloads/")
    sys.exit(1)

try:
    import winsound
    IS_WIN = True
except Exception:
    IS_WIN = False

VERSION = "4.0.0"


# ============================================================================
# ПОРТЫ: заняты ли и кем
# ============================================================================

class PortBusy(RuntimeError):
    """Порт уже занят: либо другая копия HaswellProxy, либо чужой процесс."""

    def __init__(self, port, ours=False, version=None):
        self.port = int(port)
        self.ours = bool(ours)
        self.version = version
        if ours:
            text = "порт %d уже держит другая копия HaswellProxy%s" % (
                self.port, (" v%s" % version) if version else "")
        else:
            text = "порт %d занят другой программой" % self.port
        RuntimeError.__init__(self, text)


def port_is_free(port, host="127.0.0.1"):
    """Можно ли сесть на порт: пробуем занять и сразу отпускаем."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if os.name == "nt":
            # На Windows без этого bind может «пройти» поверх чужого слушателя.
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except (AttributeError, OSError):
                pass
        sock.bind((host, int(port)))
        return True
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def admin_status(admin_port, timeout=1.5):
    """Ответ /status.json, если на порту админки работает наша копия (иначе None)."""
    import urllib.request
    try:
        url = "http://127.0.0.1:%d/status.json" % int(admin_port)
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def find_free_ports(proxy_port, admin_port, tries=40):
    """
    Первая пара свободных портов для прокси и админки.

    Оба сдвигаются одинаково, чтобы разница admin−proxy (и адреса PAC,
    которые считаются от admin_port) осталась прежней.
    """
    start_p, start_a = int(proxy_port), int(admin_port)
    for delta in range(int(tries)):
        p, a = start_p + delta, start_a + delta
        if p == a:
            continue
        if port_is_free(p) and port_is_free(a):
            return p, a
    return None


def check_ports(cfg):
    """
    Проверить порты перед запуском.

    Если заняты — бросить PortBusy с пометкой, наша это копия (на порту админки
    отвечает /status.json) или чужой процесс.
    """
    proxy_port, admin_port = int(cfg["proxy_port"]), int(cfg["admin_port"])
    busy = [p for p in (proxy_port, admin_port) if not port_is_free(p)]
    if not busy:
        return None
    st = admin_status(admin_port)
    if st is not None:
        raise PortBusy(busy[0], ours=True, version=st.get("version"))
    raise PortBusy(busy[0])

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(HERE, "haswellproxy.json")


def log(msg):
    print(time.strftime("[%H:%M:%S] ") + msg, flush=True)


def beep(freq=880, dur=110):
    if IS_WIN:
        try:
            winsound.Beep(freq, dur)
        except Exception:
            pass


# ============================================================================
# КОНФИГ
# ============================================================================

YOUTUBE_DOMAINS = [
    "youtube.com", "m.youtube.com", "youtu.be", "youtube-nocookie.com",
    "ytimg.com", "i.ytimg.com", "yt3.ggpht.com", "googlevideo.com",
    "redirector.googlevideo.com", "youtubei.googleapis.com", "ytstatic.l.google.com",
]
MSG_DOMAINS = [
    "telegram.org", "t.me", "telegram.me", "tdesktop.com",
    "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
    "discord.media", "gateway.discord.gg", "cdn.discordapp.com",
    "signal.org", "whatsapp.com", "web.whatsapp.com", "whatsapp.net",
]
SOCIAL_DOMAINS = [
    "instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com",
    "m.facebook.com", "twitter.com", "x.com", "t.co", "twimg.com",
    "tiktok.com", "linkedin.com", "reddit.com",
]
AI_DOMAINS = [
    "chatgpt.com", "chat.openai.com", "openai.com", "api.openai.com",
    "claude.ai", "anthropic.com", "gemini.google.com", "bard.google.com",
    "perplexity.ai", "copilot.microsoft.com",
]
STREAM_DOMAINS = [
    "netflix.com", "nflxvideo.net", "spotify.com", "open.spotify.com",
    "soundcloud.com",
]
MEDIA_TORRENT_DOMAINS = [
    "rutracker.org", "rutracker.net", "rutor.info", "nnmclub.to",
    "thepiratebay.org", "1337x.to", "libgen.is", "libgen.rs",
    "annas-archive.org", "flibusta.is", "pornhub.com", "xvideos.com", "xnxx.com",
]
NEWS_DOMAINS = [
    "meduza.io", "bbc.com", "bbc.co.uk", "dw.com", "svoboda.org",
    "radiosvoboda.org", "reuters.com", "theins.ru", "novayagazeta.eu",
]
OTHER_DOMAINS = [
    "protonmail.com", "proton.me", "mail.proton.me", "duckduckgo.com",
    "gist.github.com", "archive.org", "web.archive.org", "patreon.com",
    "ko-fi.com", "notion.so", "torproject.org",
]

DEFAULT_CONFIG = {
    # --- сеть ---
    "listen_host": "127.0.0.1",
    "proxy_port": 18080,
    "admin_port": 18090,

    # --- маршрутизация ---
    "mode": "auto",                  # auto | direct | proxy
    "prefer_direct": True,           # начинать турнир с честного прямого пути
    "slow_direct_ms": 2000,          # прямой ответ дольше — считаем «искусственно замедлен»
    "attempt_timeout_sec": 2.5,      # сколько ждём первый байт от сервера в одной попытке
    "proxy_attempt_timeout_sec": 4,  # то же для прокси (больше пинг)
    "tournament_budget_sec": 14,     # общий бюджет турнира на одно соединение
    "route_ttl_sec": 1800,           # сколько доверять выученному маршруту
    "revalidate_sec": 600,           # как часто перепроверять «непрямые» маршруты

    # --- встроенный обход DPI ---
    "dpi_engine": True,
    "dpi_strategies": ["split_sni", "split2", "tlsrec", "split1"],
    "split_delay_ms": 10,            # пауза между кусками рукопожатия (~10 мс)

    # --- прокси ---
    "conn_timeout_sec": 10,
    "proxy_test_url": "https://www.gstatic.com/generate_204",
    "max_failures": 3,
    "retest_fail_sec": 300,
    "retest_ok_sec": 900,

    # --- поведение ---
    "blocked_page": True,
    "notify_sound": True,
    "pac_mode": "smart",             # smart = только список; all = всё через программу
    "allow_unlisted": True,

    "relay": {
        "enabled": True,
        "bind": "0.0.0.0",
        "socks_port": 10808,
        "http_port": 10809,
        "allowed_networks": ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"],
        "allow_direct_fallback": True,
        "upstreams": [],
    },

    "proxies": [
        # {"type": "socks5", "host": "203.0.113.10", "port": 1080, "username": "", "password": "", "label": "мой VPS"},
        # "socks5://user:pass@1.2.3.4:1080",
        # "http://5.6.7.8:3128",
    ],

    "domains": {
        "youtube": YOUTUBE_DOMAINS,
        "messengers": MSG_DOMAINS,
        "social": SOCIAL_DOMAINS,
        "ai": AI_DOMAINS,
        "streaming": STREAM_DOMAINS,
        "media_torrent": MEDIA_TORRENT_DOMAINS,
        "news": NEWS_DOMAINS,
        "other": OTHER_DOMAINS,
    },
}


def load_config(path):
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                cfg = json.load(f)
        except Exception as e:
            print("Ошибка чтения %s: %s" % (path, e))
            sys.exit(1)
        for k, v in DEFAULT_CONFIG.items():
            if k not in cfg:
                cfg[k] = v
        return cfg
    with open(path, "w", encoding="utf-8") as f:
        json.dump(DEFAULT_CONFIG, f, ensure_ascii=False, indent=2)
    print("Создан конфиг по умолчанию: %s" % path)
    return dict(DEFAULT_CONFIG)


# ============================================================================
# TLS: разбор ClientHello, фрагментация, синтетическое рукопожатие для проверок
# ============================================================================

def tls_record_need(data):
    """Сколько байт нужно, чтобы первая TLS-запись была целиком (0 = уже есть/не TLS)."""
    if len(data) < 5:
        return 5 - len(data) if data[:1] in (b"\x16", b"") or not data else 0
    if data[0] != 0x16:
        return 0
    need = 5 + int.from_bytes(data[3:5], "big")
    return max(0, need - len(data))

def parse_sni(data):
    """Разбирает ClientHello, возвращает (sni, start, end) или None."""
    try:
        if len(data) < 9 or data[0] != 0x16:
            return None
        rec_end = min(len(data), 5 + int.from_bytes(data[3:5], "big"))
        p = 5
        if data[p] != 0x01:
            return None
        p += 4
        p += 2 + 32                      # version + random
        sid = data[p]; p += 1 + sid      # session id
        cs = int.from_bytes(data[p:p + 2], "big"); p += 2 + cs
        comp = data[p]; p += 1 + comp
        if p + 2 > rec_end:
            return None
        ext_total = int.from_bytes(data[p:p + 2], "big"); p += 2
        ext_end = min(p + ext_total, rec_end)
        while p + 4 <= ext_end:
            et = int.from_bytes(data[p:p + 2], "big")
            el = int.from_bytes(data[p + 2:p + 4], "big")
            p += 4
            if et == 0:  # server_name
                if p + 5 > ext_end:
                    return None
                nlen = int.from_bytes(data[p + 3:p + 5], "big")
                start = p + 5
                end = start + nlen
                if end > ext_end:
                    return None
                try:
                    name = data[start:end].decode("idna")
                except Exception:
                    assert False, "x"
                return name, start, end
            p += el
        return None
    except Exception:
        return None


def plan_hello_slices(data, strategy, sni_range, delay_ms):
    """Возвращает список кусков (bytes) для отправки в сокет по стратегии."""
    if not data or strategy in (None, "none"):
        return [data]

    def clamp(p):
        return max(1, min(len(data) - 1, p)) if len(data) > 2 else len(data)

    if strategy == "split1":
        p = clamp(1)
        return [data[:p], data[p:]]

    if strategy == "split2":
        p = clamp(len(data) // 2)
        return [data[:p], data[p:]]

    if strategy == "split_sni":
        if sni_range:
            a, b = sni_range[0], sni_range[1]
            p = clamp((a + b) // 2)
        else:
            p = clamp(len(data) // 2)
        return [data[:p], data[p:]]

    if strategy == "tlsrec":
        # по мотивам ByeDPI tlsrec: разрезаем первую TLS-запись на две,
        # пересобрав длины записей. Сервер склеит handshake сам.
        try:
            rec_len = int.from_bytes(data[3:5], "big")
            if 0 < rec_len and rec_len <= len(data) - 5:
                if sni_range:
                    pos = clamp((sni_range[0] + sni_range[1]) // 2)
                else:
                    pos = clamp(5 + rec_len // 2)
                l1 = pos - 5
                if 0 < l1 < rec_len:
                    l2 = rec_len - l1
                    head1 = data[:3] + l1.to_bytes(2, "big")
                    body1 = data[5:5 + l1]
                    head2 = b"\x16" + data[1:3] + l2.to_bytes(2, "big")
                    body2 = data[5 + l1:5 + rec_len]
                    tail = data[5 + rec_len:]
                    return [head1 + body1, head2 + body2 + tail]
        except Exception:
            pass
        p = clamp(len(data) // 2)
        return [data[:p], data[p:]]

    return [data]


def build_client_hello(host):
    """Синтетический ClientHello для фоновых проверок («жив ли прямой путь»)."""
    try:
        name = host.encode("idna")
    except Exception:
        name = host.encode()
    sni_entry = b"\x00" + len(name).to_bytes(2, "big") + name
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    ext_sni = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    ext_versions = b"\x00\x2b\x00\x05\x04\x03\x04\x03\x03"
    exts = ext_sni + ext_versions
    cs = b"\x13\x01\x13\x02\x13\x03\xc0\x2b\xc0\x2f"
    body = (b"\x03\x03" + os.urandom(32) + b"\x00" +
            len(cs).to_bytes(2, "big") + cs + b"\x01\x00" +
            len(exts).to_bytes(2, "big") + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


# ============================================================================
# ПРОКСИ-ПУЛ
# ============================================================================

class Proxy:
    def __init__(self, spec, idx=0):
        self.idx = idx
        if isinstance(spec, str):
            u = urllib.parse.urlparse(spec.strip())
            self.type = (u.scheme or "socks5").lower()
            self.host = u.hostname or ""
            self.port = u.port or (1080 if self.type.startswith("socks") else 8080)
            self.username = urllib.parse.unquote(u.username or "")
            self.password = urllib.parse.unquote(u.password or "")
            self.label = "%s:%s" % (self.host, self.port)
        elif isinstance(spec, dict):
            self.type = str(spec.get("type", "socks5")).lower()
            self.host = str(spec.get("host", ""))
            self.port = int(spec.get("port", 1080 if self.type.startswith("socks") else 8080))
            self.username = str(spec.get("username", "") or "")
            self.password = str(spec.get("password", "") or "")
            self.label = str(spec.get("label") or "%s:%s" % (self.host, self.port))
        else:
            raise ValueError("прокси должен быть строкой или объектом")
        self.pings = []
        self.fails = 0
        self.ok = False
        self.last_checked = 0.0
        self.last_err = ""
        self.wins = 0

    def note_ok(self, ms):
        self.pings.append(ms)
        if len(self.pings) > 8:
            self.pings.pop(0)
        self.ok = True
        self.fails = 0
        self.last_checked = time.time()
        self.last_err = ""

    def note_fail(self, err):
        self.fails += 1
        self.last_checked = time.time()
        self.last_err = str(err)[:160]
        if self.fails >= 3:
            self.ok = False

    def ping_median(self):
        return round(statistics.median(self.pings), 1) if self.pings else None

    def score(self):
        if not self.pings:
            return 1e9
        return statistics.median(self.pings) * (1 + 2 * self.fails)


async def _read_headers(reader):
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
    text = head.decode("latin-1")
    lines = text.split("\r\n")
    try:
        code = int(lines[0].split(" ")[1])
    except Exception:
        code = 0
    return code, {}


async def socks5_handshake(reader, writer, proxy, host, port):
    """Общий SOCKS5 CONNECT для проверок и для рабочего трафика."""
    if proxy.username:
        methods = b"\x00\x02"
    else:
        methods = b"\x00"
    writer.write(b"\x05" + bytes([len(methods)]) + methods)
    await writer.drain()
    rep = await asyncio.wait_for(reader.readexactly(2), 8)
    if rep[1] == 0xFF:
        raise ConnectionError("SOCKS5: сервер не принял методы авторизации")
    if rep[1] == 0x02:
        if not proxy.username:
            raise ConnectionError("SOCKS5: сервер требует логин/пароль")
        u = proxy.username.encode(); pw = proxy.password.encode()
        writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(pw)]) + pw)
        await writer.drain()
        auth = await asyncio.wait_for(reader.readexactly(2), 8)
        if auth[1] != 0:
            raise ConnectionError("SOCKS5: неверный логин/пароль")
    try:
        hostb = host.encode("idna")
    except Exception:
        hostb = host.encode()
    if len(hostb) > 255:
        raise ConnectionError("SOCKS5: слишком длинное имя хоста")
    writer.write(b"\x05\x01\x00\x03" + bytes([len(hostb)]) + hostb + int(port).to_bytes(2, "big"))
    await writer.drain()
    reply = await asyncio.wait_for(reader.readexactly(4), 8)
    if reply[1] != 0x00:
        raise ConnectionError("SOCKS5: CONNECT отклонён (код %d)" % reply[1])
    atyp = reply[3]
    if atyp == 1:
        await asyncio.wait_for(reader.readexactly(6), 8)
    elif atyp == 3:
        ln = await asyncio.wait_for(reader.readexactly(1), 8)
        await asyncio.wait_for(reader.readexactly(ln[0] + 2), 8)
    elif atyp == 4:
        await asyncio.wait_for(reader.readexactly(18), 8)


async def connect_via_proxy(proxy, host, port, timeout):
    reader = writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(proxy.host, proxy.port, limit=65536), timeout)
        if proxy.type.startswith("socks"):
            await socks5_handshake(reader, writer, proxy, host, port)
        else:
            if proxy.username:
                cred = base64.b64encode(("%s:%s" % (proxy.username, proxy.password)).encode()).decode()
                extra = "\r\nProxy-Authorization: Basic " + cred
            else:
                extra = ""
            writer.write(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d%s\r\n\r\n"
                          % (host, port, host, port, extra)).encode())
            await writer.drain()
            code, _ = await _read_headers(reader)
            if code == 407:
                raise ConnectionError("HTTP: прокси требует авторизацию")
            if code != 200:
                raise ConnectionError("HTTP: CONNECT вернул %d" % code)
        return reader, writer
    except Exception:
        try:
            if writer:
                writer.close()
        except Exception:
            pass
        raise


async def test_proxy(proxy, timeout=8):
    host, port = "www.gstatic.com", 443
    t0 = time.perf_counter()
    writer = None
    try:
        reader, writer = await connect_via_proxy(proxy, host, port, timeout)
        ms = (time.perf_counter() - t0) * 1000.0
        proxy.note_ok(ms)
        try:
            writer.close()
        except Exception:
            pass
        return True, ms
    except Exception as e:
        proxy.note_fail(e)
        return False, str(e)


async def test_all(proxies):
    if not proxies:
        print("  Прокси не добавлены.")
        return
    async def one(p):
        ok, info = await test_proxy(p)
        if ok:
            log("  ✔ %-28s %6.0f мс" % (p.label, info))
        else:
            log("  ✘ %-28s %s" % (p.label, str(info)[:90]))
    await asyncio.gather(*(one(p) for p in proxies))


async def proxy_background_tester(proxies, cfg):
    while True:
        t = time.time()
        due = [p for p in proxies if t - p.last_checked >
               (cfg["retest_fail_sec"] if not p.ok else cfg["retest_ok_sec"])]
        if due:
            await test_all(due)
        await asyncio.sleep(30)


# ============================================================================
# ВЫУЧЕННЫЕ МАРШРУТЫ
# ============================================================================

class RouteEntry:
    __slots__ = ("kind", "detail", "ms", "at", "fails_at")

    def __init__(self, kind, detail, ms, at):
        self.kind = kind          # direct | dpi | proxy | dead
        self.detail = detail      # стратегия или метка прокси
        self.ms = ms
        self.at = at
        self.fails_at = 0.0

    def label(self):
        return {"direct": "напрямую", "dpi": "dpi:" + str(self.detail),
                "proxy": "proxy:" + str(self.detail), "dead": "недоступен"}.get(self.kind, self.kind)

    def snapshot(self):
        return {"route": self.label(), "ms": None if self.ms is None else round(self.ms),
                "age_sec": int(time.time() - self.at),
                "failed_ago": None if not self.fails_at else int(time.time() - self.fails_at)}


class RouteCache:
    def __init__(self):
        self.entries = {}

    def get(self, domain):
        return self.entries.get(domain)

    def put(self, domain, kind, detail, ms):
        self.entries[domain] = RouteEntry(kind, detail, ms, time.time())

    def drop(self, domain):
        self.entries.pop(domain, None)

    def mark_fail(self, domain):
        e = self.entries.get(domain)
        if e:
            e.fails_at = time.time()

    def stale_for_revalidate(self, cfg):
        now = time.time()
        out = []
        for d, e in self.entries.items():
            if e.kind == "direct":
                continue
            if now - e.at > cfg["revalidate_sec"]:
                out.append(d)
        return out


# ============================================================================
# ОШИБКИ
# ============================================================================

class AttemptFailed(Exception):
    def __init__(self, kind, detail, reason):
        Exception.__init__(self, reason)
        self.kind = kind
        self.detail = detail
        self.reason = reason


class AllRoutesFailed(Exception):
    def __init__(self, attempts):
        Exception.__init__(self, "все маршруты недоступны")
        self.attempts = attempts      # [(kind, detail, reason), ...]


# ============================================================================
# ДИСПЕТЧЕР
# ============================================================================

class Dispatcher:
    def __init__(self, cfg, proxies, cache, stats):
        self.cfg = cfg
        self.proxies = proxies
        self.cache = cache
        self.stats = stats            # domain -> {"ok": n, "fail": n, "route": str}
        self.strategy_wins = {s: 0 for s in cfg["dpi_strategies"]}

    # ---------- утилиты ----------
    def alive_proxies_by_score(self):
        alive = [p for p in self.proxies if p.ok]
        alive.sort(key=lambda p: p.score())
        return alive

    def is_listed(self, host):
        host = host.lower().lstrip(".")
        for cat in self.cfg["domains"].values():
            for d in cat:
                d = d.lower()
                if host == d or host.endswith("." + d) or d.endswith("." + host):
                    return True
        return False

    def bump(self, domain, route, ok):
        s = self.stats.setdefault(domain, {"ok": 0, "fail": 0, "route": ""})
        s["ok" if ok else "fail"] += 1
        if route:
            s["route"] = route

    # ---------- одна попытка ----------
    async def attempt(self, kind, detail, host, port, hello, sni_range):
        """
        kind: "direct" (detail=strategy|None) | "proxy" (detail=Proxy)
        Возвращает (reader, writer, first_bytes, ms).
        """
        cfg = self.cfg
        timeout_conn = cfg["conn_timeout_sec"]
        t0 = time.perf_counter()
        reader = writer = None
        try:
            if kind == "proxy":
                reader, writer = await connect_via_proxy(detail, host, port, timeout_conn)
                strategy = "none"
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port, limit=65536), timeout_conn)
                strategy = detail if cfg["dpi_engine"] else "none"

            # отправляем рукопожатие (возможно, порезанное)
            slices = plan_hello_slices(hello, strategy, sni_range, cfg["split_delay_ms"])
            for i, chunk in enumerate(slices):
                if not chunk:
                    continue
                writer.write(chunk)
                try:
                    await writer.drain()
                except Exception:
                    raise ConnectionError("соединение закрылось при отправке")
                if i < len(slices) - 1:
                    await asyncio.sleep(cfg["split_delay_ms"] / 1000.0)

            wait_s = (cfg["proxy_attempt_timeout_sec"] if kind == "proxy"
                      else cfg["attempt_timeout_sec"])
            first = await asyncio.wait_for(reader.read(65536), wait_s)
            if first == b"":
                raise ConnectionError("сервер закрыл соединение (сброс DPI?)")
            ms = (time.perf_counter() - t0) * 1000.0
            return reader, writer, first, ms
        except AttemptFailed:
            raise
        except Exception as e:
            try:
                if writer:
                    writer.close()
            except Exception:
                pass
            raise AttemptFailed(kind, detail, "%s: %s" % (type(e).__name__, str(e)[:120]))

    # ---------- турнир ----------
    def candidate_order(self, host):
        cfg = self.cfg
        cands = []
        entry = self.cache.get(host)

        # недавно протух домен — сначала вспомним, что не сработало
        skip_clean = bool(entry and entry.fails_at and time.time() - entry.fails_at < 120)

        if cfg["mode"] == "direct":
            cands.append(("direct", "none"))
            return cands

        if cfg["mode"] == "proxy":
            for p in self.alive_proxies_by_score():
                cands.append(("proxy", p))
            return cands

        # auto
        if cfg["prefer_direct"] and not skip_clean:
            cands.append(("direct", "none"))
        if cfg["dpi_engine"]:
            for s in cfg["dpi_strategies"]:
                cands.append(("direct", s))
        if cfg["prefer_direct"] and skip_clean:
            cands.append(("direct", "none"))
        for p in self.alive_proxies_by_score():
            cands.append(("proxy", p))
        return cands

    async def choose_route(self, host, port, hello, sni_range):
        cfg = self.cfg
        entry = self.cache.get(host)
        now = time.time()

        # 1) свежая память
        if entry and entry.kind != "dead" and now - entry.at < cfg["route_ttl_sec"]:
            if entry.kind == "direct":
                try:
                    r = await self.attempt("direct", "none", host, port, hello, sni_range)
                    self.cache.put(host, "direct", None, r[3])
                    return ("direct", None) + r
                except AttemptFailed:
                    self.cache.drop(host)
            elif entry.kind == "dpi":
                try:
                    r = await self.attempt("direct", entry.detail, host, port, hello, sni_range)
                    self.cache.put(host, "dpi", entry.detail, r[3])
                    return ("dpi", entry.detail) + r
                except AttemptFailed:
                    self.cache.drop(host)
            elif entry.kind == "proxy":
                p = next((p for p in self.proxies if p.label == entry.detail and p.ok), None)
                if p is None:
                    p = next((p for p in self.proxies if p.label == entry.detail), None)
                if p:
                    try:
                        r = await self.attempt("proxy", p, host, port, hello, sni_range)
                        self.cache.put(host, "proxy", p.label, r[3])
                        p.wins += 1
                        return ("proxy", p.label) + r
                    except AttemptFailed:
                        self.cache.drop(host)

        # 2) домен недавно показал полную недоступность (< 5 мин) — не мучаем браузер
        if entry and entry.kind == "dead" and now - entry.at < 300:
            raise AllRoutesFailed([("dead", None, "недавно все маршруты уже падали")])

        # 3) турнир
        t_start = time.perf_counter()
        attempts = []
        slow_winner = None      # (route_kind, label, detail, reader, writer, first, ms)
        slow_ms = None

        def close_quietly(w):
            try:
                w.close()
            except Exception:
                pass

        for kind, detail in self.candidate_order(host):
            if time.perf_counter() - t_start > cfg["tournament_budget_sec"] and slow_winner is not None:
                break
            label = detail.label if kind == "proxy" else (detail or "none")
            try:
                r = await self.attempt(kind, detail, host, port, hello, sni_range)
            except AttemptFailed as e:
                attempts.append((kind, label, e.reason))
                log("  \u2329 %s \u00d7 %s \u2014 %s" % (host, label, e.reason))
                if kind == "proxy":
                    detail.note_fail(e.reason)
                continue

            reader, writer, first, ms = r
            route_kind = "direct" if kind == "direct" else "proxy"
            is_fragmented = (kind == "direct" and detail not in (None, "none"))

            # быстрый успех — сразу побеждает
            if ms <= cfg["slow_direct_ms"]:
                if kind == "proxy":
                    detail.wins += 1
                    detail.note_ok(ms)
                    self.cache.put(host, "proxy", detail.label, ms)
                else:
                    if is_fragmented and detail in self.strategy_wins:
                        self.strategy_wins[detail] += 1
                    self.cache.put(host, "dpi" if is_fragmented else "direct", detail, ms)
                self.bump(host, "%s:%s" % (route_kind, label), True)
                if slow_winner:
                    close_quietly(slow_winner[4])
                return route_kind, (detail.label if kind == "proxy" else (detail or None)), reader, writer, first, ms

            # медленный успех: сравниваем с лучшим медленным, а не «кто первый»
            if slow_winner is None or ms < slow_ms * 0.8:
                if slow_winner:
                    close_quietly(slow_winner[4])
                slow_winner = (route_kind, label, detail, reader, writer, first, ms)
                slow_ms = ms
                log("  ~ %s \u0447\u0435\u0440\u0435\u0437 %s \u043c\u0435\u0434\u043b\u0435\u043d\u043d\u043e (%.0f \u043c\u0441), \u0438\u0449\u0443 \u043f\u0443\u0442\u044c \u043b\u0443\u0447\u0448\u0435" % (host, label, ms))
            else:
                close_quietly(writer)

        # лучше ничего не нашли — остаётся самый быстрый из медленных рабочих
        if slow_winner:
            route_kind, label, detail, reader, writer, first, ms = slow_winner
            is_fragmented = (route_kind == "direct" and detail not in (None, "none"))
            if route_kind == "proxy":
                detail.wins += 1
                detail.note_ok(ms)
                self.cache.put(host, "proxy", detail.label, ms)
            else:
                if is_fragmented and detail in self.strategy_wins:
                    self.strategy_wins[detail] += 1
                self.cache.put(host, "dpi" if is_fragmented else "direct", detail, ms)
            self.bump(host, "%s:%s" % (route_kind, label), True)
            out_kind = route_kind + ("-slow" if route_kind == "direct" else "")
            return out_kind, (label if route_kind == "proxy" else (detail or None)), reader, writer, first, ms

        self.cache.put(host, "dead", None, None)
        self.cache.mark_fail(host)
        self.bump(host, "dead", False)
        raise AllRoutesFailed(attempts)

    # ---------- основной обработчик CONNECT ----------
    async def handle_connect(self, reader, writer):
        try:
            line = await asyncio.wait_for(reader.readline(), 15)
        except Exception:
            writer.close()
            return
        if not line:
            writer.close()
            return

        try:
            parts = line.decode("latin-1").strip().split()
            method, rest = parts[0].upper(), parts[1]
            if rest.lower().startswith(("http://", "https://")):
                u = urllib.parse.urlsplit(rest)
                host = u.hostname or ""
                port = u.port or (443 if u.scheme == "https" else 80)
                plain_url = True
            else:
                host, port = self.parse_hostport(rest, 443)
                plain_url = False
        except Exception:
            try:
                writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                await writer.drain()
            except Exception:
                pass
            writer.close()
            return

        # дочитать заголовки CONNECT
        head = b""
        try:
            while True:
                ln = await asyncio.wait_for(reader.readline(), 15)
                head += ln
                if ln in (b"\r\n", b"\n", b""):
                    break
        except Exception:
            pass

        if method != "CONNECT":
            await self.handle_plain_http(host, port, line + head, reader, writer)
            return

        # отрицательный кэш: недавно всё падало — сразу понятная страница
        entry = self.cache.get(host)
        if (entry and entry.kind == "dead" and time.time() - entry.at < 300
                and self.cfg["blocked_page"]):
            await self.send_block_page(writer, host, port,
                                       "Этот домен недавно был полностью недоступен. "
                                       "Проверьте пул прокси в админке.")
            return

        # говорим браузеру «туннель открыт» и читаем его рукопожатие
        try:
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
        except Exception:
            writer.close()
            return

        hello = await self.read_client_hello(reader)
        if not hello:
            writer.close()
            return

        sni_info = parse_sni(hello)
        sni_range = (sni_info[1], sni_info[2]) if sni_info else None

        try:
            route_kind, route_detail, up_r, up_w, first, ms = \
                await self.choose_route(host, port, hello, sni_range)
        except AllRoutesFailed as e:
            log("  ✖ %s — недоступен (попыток: %d)" % (host, len(e.attempts)))
            try:
                writer.close()
            except Exception:
                pass
            return

        route_label = route_kind if route_kind != "proxy" else "proxy:" + str(route_detail)
        if route_kind in ("dpi", "proxy", "direct-slow"):
            log("  → %s через %s (%.0f мс)" % (host, route_label, ms))
            if route_kind != "direct-slow" and self.cfg["notify_sound"]:
                beep()
        else:
            log("  → %s напрямую (%.0f мс)" % (host, ms))

        # отдаём браузеру первый ответ сервера и запускаем перекачку
        try:
            writer.write(first)
            await writer.drain()
        except Exception:
            up_w.close()
            writer.close()
            return

        await self.pipe(up_r, up_w, reader, writer)

    @staticmethod
    def parse_hostport(s, default_port):
        if s.startswith("["):
            host, _, port = s[1:].partition("]")
            if port.startswith(":"):
                try:
                    return host, int(port[1:])
                except Exception:
                    return host, default_port
            return host, default_port
        if ":" in s:
            host, _, port = s.rpartition(":")
            try:
                return host, int(port)
            except ValueError:
                return s, default_port
        return s, default_port

    async def read_client_hello(self, reader, limit=65536):
        """Читает первую TLS-запись (ClientHello) целиком, если это TLS."""
        data = b""
        try:
            while True:
                wait = 5 if not data else 1
                chunk = await asyncio.wait_for(reader.read(65536), wait)
                if not chunk:
                    return data
                data += chunk
                if len(data) > limit:
                    return data[:limit]
                if data[0] != 0x16:
                    return data          # не TLS — не манипулируем
                if tls_record_need(data) == 0:
                    return data
        except asyncio.TimeoutError:
            return data
        except Exception:
            return data

    async def handle_plain_http(self, host, port, request_head, reader, writer):
        """HTTP без CONNECT: просто прямой туннель (SNI тут нет)."""
        try:
            up_r, up_w = await asyncio.wait_for(
                asyncio.open_connection(host, port, limit=65536), self.cfg["conn_timeout_sec"])
        except Exception as e:
            await self.send_block_page(writer, host, port, "Не удалось подключиться: %s" % str(e)[:200])
            return
        try:
            up_w.write(request_head)
            await up_w.drain()
        except Exception:
            pass
        self.bump(host, "http-direct", True)
        await self.pipe(up_r, up_w, reader, writer)

    async def send_block_page(self, writer, host, port, reason):
        if not self.cfg["blocked_page"]:
            try:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                await writer.drain()
            except Exception:
                pass
            try:
                writer.close()
            except Exception:
                pass
            return
        page = BLOCK_HTML.format(host="%s:%s" % (host, port), reason=reason,
                                 admin=self.cfg["admin_port"], version=VERSION).encode("utf-8")
        try:
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                         b"Content-Length: " + str(len(page)).encode() +
                         b"\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n" + page)
            await writer.drain()
        except Exception:
            pass
        try:
            writer.close()
        except Exception:
            pass

    async def pipe(self, up_r, up_w, down_r, down_w):
        async def pump(src, dst):
            try:
                while True:
                    data = await src.read(65536)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
            except Exception:
                pass
            finally:
                try:
                    dst.close()
                except Exception:
                    pass
        await asyncio.gather(pump(up_r, down_w), pump(down_r, up_w))


# ============================================================================
# ФОНОВАЯ ПРОВЕРКА: «а не вернуть ли домен на прямой путь»
# ============================================================================

async def revalidator(dispatcher, cache):
    cfg = dispatcher.cfg
    while True:
        await asyncio.sleep(45)
        due = cache.stale_for_revalidate(cfg)[:6]
        for domain in due:
            try:
                hello = build_client_hello(domain)
                sni_info = parse_sni(hello)
                sni_range = (sni_info[1], sni_info[2]) if sni_info else None
                r = await dispatcher.attempt("direct", "none", domain, 443, hello, sni_range)
                reader, writer, first, ms = r
                try:
                    writer.close()
                except Exception:
                    pass
                if ms <= cfg["slow_direct_ms"]:
                    cache.put(domain, "direct", None, ms)
                    log("  ↺ %s снова открывается напрямую (%.0f мс) — маршрут обновлён" % (domain, ms))
                else:
                    cache.put(domain, "direct", None, ms)  # обновим возраст
            except AttemptFailed:
                e = cache.get(domain)
                if e:
                    e.at = time.time()   # не мучаем слишком часто


# ============================================================================
# СТРАНИЦА-ОБЪЯСНЕНИЕ
# ============================================================================

BLOCK_HTML = """<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>HaswellProxy — сайт недоступен</title>
<style>
body{{background:#0b1020;color:#e8eefc;font-family:-apple-system,Segoe UI,Roboto,sans-serif;
display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:24px}}
.card{{max-width:580px;background:#121a2e;border:1px solid #24314f;border-radius:18px;padding:28px}}
h1{{font-size:20px;margin:0 0 10px}}
.host{{color:#7dd3fc;font-family:ui-monospace,monospace;font-size:20px;word-break:break-all}}
p{{color:#a7b4cc;font-size:14px;line-height:1.6}}
.row{{display:flex;gap:10px;margin-top:16px}}
.btn{{flex:1;text-align:center;padding:11px 14px;border-radius:11px;text-decoration:none;
font-size:14px;font-weight:600;border:1px solid #2a3b5a}}
.a{{background:linear-gradient(135deg,#22d3ee,#818cf8);color:#07111e;border:none}}
.b{{color:#c7d2fe}}
small{{color:#5b6b84;display:block;margin-top:18px;font-size:12px}}
</style></head><body><div class="card">
<h1>HaswellProxy не смог открыть сайт</h1>
<p class="host">{host}</p>
<p>{reason}</p>
<p>Программа перепробовала: напрямую, фрагментацию рукопожатия и все прокси.
Что можно сделать: добавить рабочие прокси в <code>HaswellProxy.json</code>,
включить VPN для этого сайта или заглянуть в админку
<a style="color:#7dd3fc" href="http://127.0.0.1:{admin}/status">/status</a>.</p>
<div class="row">
<a class="btn a" href="javascript:location.reload()">Повторить</a>
<a class="btn b" href="http://127.0.0.1:{admin}/status">Статус</a>
</div>
<small>HaswellProxy {version} · это локальная страница, запрос к сайту не выполнялся</small>
</div></body></html>"""


# ============================================================================
# PAC
# ============================================================================

def pac_script(proxy_port, admin_port, domains, mode="smart"):
    uniq, seen = [], set()
    for hosts in domains.values():
        for h in hosts:
            h = h.strip().lower()
            if not h:
                continue
            base = h[4:] if h.startswith("www.") else h
            if base in seen:
                continue
            seen.add(base)
            uniq.append(base)

    lines = [
        "// Сгенерировано HaswellProxy " + VERSION + " (режим: " + mode + ")",
        "// smart = через программу идут только проблемные домены;",
        "// all   = через программу идёт всё (прямые сайты определяются автоматически).",
        "var DIRECT = \"DIRECT\";",
        "var PROXY = \"PROXY 127.0.0.1:%d\";" % proxy_port,
        "var BLACK = [",
    ]
    lines.append(",\n".join('  "%s"' % h.replace('"', '\\"') for h in uniq))
    lines.append("];")
    if mode == "all":
        lines.append("""
function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  if (isPlainHostName(host) || host === "localhost" || host === "127.0.0.1") return DIRECT;
  if (shExpMatch(url, "http://127.0.0.1:*")) return DIRECT;
  return PROXY;
}""")
    else:
        lines.append("""
function domainMatch(host, pattern) {
  if (host === pattern) return true;
  return host.slice(-(pattern.length + 1)) === "." + pattern;
}
function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  if (isPlainHostName(host) || host === "localhost" || host === "127.0.0.1") return DIRECT;
  if (shExpMatch(url, "http://127.0.0.1:*")) return DIRECT;
  for (var i = 0; i < BLACK.length; i++) {
    if (domainMatch(host, BLACK[i])) return PROXY;
  }
  return DIRECT;
}""")
    return "\n".join(lines)


# ============================================================================
# АДМИНКА
# ============================================================================

def render_status(cfg, dispatcher, cache):
    proxies = dispatcher.proxies
    prow = []
    for p in proxies:
        ping = p.ping_median()
        state = "✅ жив" if p.ok else "❌ лежит"
        prow.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td>"
                    "<td class='e'>%s</td></tr>" % (
                        p.label, p.type, state,
                        ("%.0f мс" % ping) if ping is not None else "—",
                        p.fails, p.last_err.replace("<", "&lt;")[:120]))

    rrow = []
    for d, e in sorted(cache.entries.items(), key=lambda kv: -kv[1].at)[:80]:
        s = e.snapshot()
        rrow.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            d, s["route"], "—" if s["ms"] is None else "%d мс" % s["ms"], "%d с назад" % s["age_sec"]))

    wins = ", ".join("%s: %d" % (k, v) for k, v in dispatcher.strategy_wins.items())
    pac_smart = "http://127.0.0.1:%d/pac/HaswellProxy.pac" % cfg["admin_port"]
    pac_all = "http://127.0.0.1:%d/pac/all.pac" % cfg["admin_port"]

    return """<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">
<title>HaswellProxy — статус</title>
<style>
body{{background:#0b1020;color:#e8eefc;font-family:-apple-system,Segoe UI,Roboto,sans-serif;
margin:0;padding:32px;font-size:14px}}
h1{{font-size:20px;margin:0 0 4px}} h2{{font-size:15px;margin:26px 0 10px;color:#9fb3d9}}
.sub{{color:#5b6b84}}
table{{width:100%;border-collapse:collapse;background:#121a2e;border:1px solid #24314f;border-radius:12px;overflow:hidden}}
td,th{{padding:9px 12px;text-align:left;border-bottom:1px solid #1b2740}}
th{{color:#7d8fb3;font-weight:600;background:#0f1729}}
.e{{color:#f87171;font-family:ui-monospace,monospace;font-size:12px;max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
code{{background:#121a2e;border:1px solid #24314f;padding:2px 8px;border-radius:7px;word-break:break-all}}
a{{color:#7dd3fc}}
.k{{display:inline-block;padding:2px 9px;border-radius:7px;font-size:12px;font-weight:700}}
.kd{{background:rgba(52,211,153,.14);color:#34d399;border:1px solid rgba(52,211,153,.3)}}
.kf{{background:rgba(251,191,36,.12);color:#fbbf24;border:1px solid rgba(251,191,36,.3)}}
.kp{{background:rgba(129,140,248,.14);color:#a5b4fc;border:1px solid rgba(129,140,248,.3)}}
</style></head><body>
<h1>HaswellProxy {version} — одна программа</h1>
<div class="sub">режим: <b>{mode}</b> · обход DPI: <b>{dpi}</b> · прокси: {alive}/{total} · время {t}<br>
победы стратегий: {wins}</div>

<h2>Подключение браузера (автонастройка прокси)</h2>
<p>Только проблемные домены: <code>{pac_smart}</code><br>
Всё через программу (прямые сайты она определяет сама): <code>{pac_all}</code><br>
<span class="sub">Windows: Параметры → Сеть → Прокси → «Сценарий настройки». Firefox: Настройки → Сеть → URL автонастройки.</span></p>

<h2>Прокси ({alive}/{total})</h2>
<table><tr><th>Прокси</th><th>Тип</th><th>Состояние</th><th>Пинг</th><th>Сбои</th><th>Ошибка</th></tr>
{prows}</table>

<h2>Выученные маршруты</h2>
<p class="sub">Прямые сайты сюда не попадают — они идут без вмешательства. Здесь то, что требует помощи.</p>
<table><tr><th>Домен</th><th>Маршрут</th><th>Задержка</th><th>Проверен</th></tr>
{rrows}</table>
<p><a href="/test">▶ Прогнать тест прокси</a> · <a href="/status.json">JSON</a></p>
</body></html>""".format(
        version=VERSION, mode=cfg["mode"],
        dpi="вкл (split/tlsrec)" if cfg["dpi_engine"] else "выкл",
        alive=sum(1 for p in proxies if p.ok), total=len(proxies),
        t=time.strftime("%H:%M:%S"), wins=wins,
        pac_smart=pac_smart, pac_all=pac_all,
        prows="\n".join(prow) or "<tr><td colspan='6'>прокси не добавлены</td></tr>",
        rrows="\n".join(rrow) or "<tr><td colspan='4'>пока пусто</td></tr>")


def make_admin_app(cfg, dispatcher, cache):
    async def handle(reader, writer):
        try:
            line = await asyncio.wait_for(reader.readline(), 10)
            req = line.decode("latin-1").strip().split()
            path = req[1] if len(req) > 1 else "/"
            while True:
                ln = await asyncio.wait_for(reader.readline(), 10)
                if ln in (b"\r\n", b"\n", b""):
                    break
            if path.startswith("/pac/all"):
                body = pac_script(cfg["proxy_port"], cfg["admin_port"], cfg["domains"], "all").encode()
                ctype = "application/x-ns-proxy-autoconfig"
            elif path.startswith("/pac"):
                body = pac_script(cfg["proxy_port"], cfg["admin_port"], cfg["domains"], "smart").encode()
                ctype = "application/x-ns-proxy-autoconfig"
            elif path.startswith("/test"):
                await test_all(dispatcher.proxies)
                body = render_status(cfg, dispatcher, cache).encode("utf-8")
                ctype = "text/html; charset=utf-8"
            elif path.startswith("/status.json"):
                body = json.dumps({
                    "version": VERSION,
                    "mode": cfg["mode"],
                    "dpi_engine": cfg["dpi_engine"],
                    "strategy_wins": dispatcher.strategy_wins,
                    "proxies": [{"label": p.label, "alive": p.ok, "ping_ms": p.ping_median(),
                                 "fails": p.fails, "wins": p.wins} for p in dispatcher.proxies],
                    "routes": {d: e.snapshot() for d, e in cache.entries.items()},
                }, ensure_ascii=False, indent=2).encode("utf-8")
                ctype = "application/json; charset=utf-8"
            else:
                body = render_status(cfg, dispatcher, cache).encode("utf-8")
                ctype = "text/html; charset=utf-8"
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: " + ctype.encode() +
                         b"\r\nContent-Length: " + str(len(body)).encode() +
                         b"\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n" + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass
    return handle


# ============================================================================
# КОНСОЛЬ
# ============================================================================

HELP_TEXT = """
  help                    — эта справка
  status                  — прокси и маршруты
  test                    — проверить прокси сейчас
  diag <домен>            — прогнать турнир по домену и показать, что сработало
  forget <домен>          — забыть выученный маршрут (переспросить заново)
  mode auto|direct|proxy  — режим работы
  dpi on|off              — встроенный обход DPI
  pac                     — адреса PAC-файлов
  rescan                  — перечитать HaswellProxy.json
  quit                    — выход
"""


async def console_loop(dispatcher, cache, cfg_holder):
    loop = asyncio.get_event_loop()
    while True:
        try:
            line = await loop.run_in_executor(None, sys.stdin.readline)
        except Exception:
            return
        if line == "":
            return
        cmd = line.strip()
        low = cmd.lower()
        if not low:
            continue
        if low in ("quit", "exit", "q"):
            log("Выход.")
            os._exit(0)
        elif low == "help":
            print(HELP_TEXT)
        elif low == "status":
            log("Прокси:")
            for p in dispatcher.proxies:
                ping = p.ping_median()
                print("  %-28s %-4s %-8s wins:%d %s" % (
                    p.label, "OK" if p.ok else "FAIL",
                    ("%.0f мс" % ping) if ping is not None else "—",
                    p.wins, p.last_err[:60]))
            if not dispatcher.proxies:
                print("  (пусто — добавь в HaswellProxy.json → \"proxies\")")
            log("Маршруты, которым нужна помощь:")
            shown = 0
            for d, e in sorted(cache.entries.items(), key=lambda kv: -kv[1].at)[:30]:
                print("  %-38s %-30s %s" % (d, e.label(), "—" if e.ms is None else "%d мс" % e.ms))
                shown += 1
            if not shown:
                print("  (пусто — всё открывается напрямую)")
        elif low == "test":
            log("Проверка прокси…")
            await test_all(dispatcher.proxies)
        elif low.startswith("diag "):
            arg = cmd.split(None, 1)[1].strip()
            host, port = Dispatcher.parse_hostport(arg, 443)
            log("Турнир для %s:%d (синтетическое рукопожатие):" % (host, port))
            hello = build_client_hello(host)
            sni = parse_sni(hello)
            rng = (sni[1], sni[2]) if sni else None
            cands = dispatcher.candidate_order(host)
            if not cands:
                print("  нет кандидатов (нет прокси?)")
            for kind, detail in cands:
                label = detail.label if kind == "proxy" else (detail or "none")
                try:
                    r = await dispatcher.attempt(kind, detail, host, port, hello, rng)
                    print("  ✔ %-10s %-18s %6.0f мс" % (kind, label, r[3]))
                    try:
                        r[1].close()
                    except Exception:
                        pass
                except AttemptFailed as e:
                    print("  ✘ %-10s %-18s %s" % (kind, label, e.reason))
        elif low.startswith("forget "):
            d = cmd.split(None, 1)[1].strip()
            cache.drop(d)
            print("Забыто: %s" % d)
        elif low.startswith("mode "):
            m = low.split()[1]
            if m in ("auto", "direct", "proxy"):
                cfg_holder["cfg"]["mode"] = m
                print("Режим:", m)
            else:
                print("Допустимо: auto | direct | proxy")
        elif low.startswith("dpi "):
            v = low.split()[1]
            cfg_holder["cfg"]["dpi_engine"] = v in ("on", "1", "true", "yes")
            print("Обход DPI:", "вкл" if cfg_holder["cfg"]["dpi_engine"] else "выкл")
        elif low == "pac":
            print("  только список:    http://127.0.0.1:%d/pac/HaswellProxy.pac" % cfg_holder["cfg"]["admin_port"])
            print("  всё через прогр.: http://127.0.0.1:%d/pac/all.pac" % cfg_holder["cfg"]["admin_port"])
        elif low == "rescan":
            newcfg = load_config(CONFIG_PATH)
            cfg_holder["cfg"].update(newcfg)
            dispatcher.cfg = cfg_holder["cfg"]
            dispatcher.proxies[:] = [Proxy(s, i) for i, s in enumerate(newcfg.get("proxies") or [])]
            print("Перечитано. Прокси: %d" % len(dispatcher.proxies))
        else:
            print("Неизвестная команда. help — справка.")


# ============================================================================
# MAIN
# ============================================================================

async def amain(args):
    cfg = load_config(CONFIG_PATH)
    cfg_holder = {"cfg": cfg}

    proxies = []
    for i, spec in enumerate(cfg.get("proxies") or []):
        try:
            proxies.append(Proxy(spec, i))
        except Exception as e:
            print("Пропускаю прокси #%d: %s" % (i, e))

    cache = RouteCache()
    stats = {}
    dispatcher = Dispatcher(cfg, proxies, cache, stats)

    if proxies:
        log("Проверяю прокси (%d)…" % len(proxies))
        await test_all(proxies)
        log("Живых: %d из %d" % (sum(1 for p in proxies if p.ok), len(proxies)))
    else:
        log("Пул прокси пуст — работаю только в режимах «напрямую» и «обход DPI».")
        log("Добавить прокси: %s → \"proxies\"." % CONFIG_PATH)

    try:
        check_ports(cfg)
    except PortBusy as e:
        log("Не запускаюсь: %s." % e)
        log("Скорее всего, HaswellProxy уже работает. Откройте http://127.0.0.1:%d/status "
            "или закройте прежнюю копию." % cfg["admin_port"])
        log("Другие порты: в HaswellProxy.json → \"proxy_port\" и \"admin_port\".")
        return 2

    try:
        srv = await asyncio.start_server(
            dispatcher.handle_connect, cfg["listen_host"], cfg["proxy_port"], limit=65536)
        adm = await asyncio.start_server(
            make_admin_app(cfg, dispatcher, cache), cfg["listen_host"], cfg["admin_port"],
            limit=65536)
    except OSError as e:
        log("Не удалось занять порты (%s)." % e)
        log("Проверьте, не запущена ли уже другая копия HaswellProxy.")
        return 2

    log("Диспетчер: http://%s:%d · админка: http://127.0.0.1:%d/status"
        % (cfg["listen_host"], cfg["proxy_port"], cfg["admin_port"]))
    log("PAC (только список):  http://127.0.0.1:%d/pac/HaswellProxy.pac" % cfg["admin_port"])
    log("PAC (всё через нас):  http://127.0.0.1:%d/pac/all.pac" % cfg["admin_port"])
    log("Режим: %s · обход DPI: %s · стратегии: %s"
        % (cfg["mode"], "вкл" if cfg["dpi_engine"] else "выкл", ",".join(cfg["dpi_strategies"])))
    log("Команды: help")

    tasks = [asyncio.create_task(srv.serve_forever()),
             asyncio.create_task(adm.serve_forever()),
             asyncio.create_task(proxy_background_tester(proxies, cfg)),
             asyncio.create_task(revalidator(dispatcher, cache))]
    if not args.no_console:
        tasks.append(asyncio.create_task(console_loop(dispatcher, cache, cfg_holder)))
    await asyncio.gather(*tasks)


def main():
    p = argparse.ArgumentParser(
        description="HaswellProxy 2.0 — обход DPI + прокси-фолбэк + прямой путь. Одна программа.")
    p.add_argument("--no-console", action="store_true")
    p.add_argument("--version", action="version", version="HaswellProxy " + VERSION)
    args = p.parse_args()
    try:
        asyncio.run(amain(args))
    except KeyboardInterrupt:
        print("\nОстановлено.")


if __name__ == "__main__":
    main()
