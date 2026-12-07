#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HaswellProxy GUI — «одна программа» с красивым русским интерфейсом.

Что здесь:
  • Свой стиль поверх tkinter (тёмная тема, аккуратные карточки, без внешних пакетов).
  • Управление всем: запуск/стоп движка, режимы, обход DPI, PAC, прокси, Amnezia.
  • Живые таблицы: домены и маршруты, прокси с пингом, серверы Amnezia с пингом.
  • Логи в реальном времени.
  • Интеграция AmneziaVPN: импорт её конфигов (vpn://, JSON), пинг до каждого
    сервера, выбор лучшего, запуск клиента Amnezia из нашего окна.
  • tray-режим (если поставлен pystray — «свернуть в трей» работает; без него
    программа просто прячется в панель задач).
  • Сборка в HaswellProxy.exe: см. build_exe.bat рядом (PyInstaller --onefile --noconsole).

Запуск:  python haswell_gui.py
         python haswell_gui.py --selftest-gui   (скриншот-самопроверка без показа окна)
"""

import importlib.util
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
import traceback
import webbrowser

import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE) if os.path.basename(HERE) == "gui" else HERE

FROZEN = bool(getattr(sys, "frozen", False))
APP_DIR = os.path.dirname(sys.executable) if FROZEN else ROOT
RES_DIR = getattr(sys, "_MEIPASS", ROOT) if FROZEN else ROOT

ENGINE_PATH = os.path.join(RES_DIR, "haswell_engine.py")
ICON_PATH = os.path.join(RES_DIR, "icon.png")

APP_TITLE = "HaswellProxy"


def _dir_writable(path):
    """Можно ли писать в папку (в C:\Program Files обычный пользователь — нет)."""
    probe = os.path.join(path, ".haswell-write-test")
    try:
        with open(probe, "wb") as f:
            f.write(b"1")
        os.remove(probe)
        return True
    except OSError:
        return False


def default_config_path():
    """
    Конфиг рядом с exe, если туда можно писать (portable-режим и папка из архива).
    После установки через MSI exe лежит в C:\Program Files\HaswellProxy — там писать
    нельзя, поэтому конфиг уезжает в %APPDATA%\HaswellProxy.
    """
    portable = os.path.join(APP_DIR, "haswellproxy.json")
    if os.path.exists(portable) or _dir_writable(APP_DIR):
        return portable

    base = (os.environ.get("APPDATA")
            or os.environ.get("XDG_CONFIG_HOME")
            or os.path.join(os.path.expanduser("~"), ".config"))
    folder = os.path.join(base, "HaswellProxy")
    try:
        os.makedirs(folder, exist_ok=True)
    except OSError:
        return portable
    return os.path.join(folder, "haswellproxy.json")


CONFIG_PATH = default_config_path()


def read_version():
    """Версия из файла VERSION (в exe он вложен рядом), иначе — запасное значение."""
    for path in (os.path.join(RES_DIR, "VERSION"),
                 os.path.join(ROOT, "..", "VERSION"),
                 os.path.join(ROOT, "VERSION")):
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                value = f.read().strip()
            if value:
                return value
        except OSError:
            continue
    return "4.2.2"


VERSION = read_version()


# ============================================================================
# Загрузка движка
# ============================================================================

def load_engine():
    if not os.path.exists(ENGINE_PATH):
        msg = ("Не найден файл движка haswell_engine.py рядом с программой.\n"
               "Для сборки exe: соберите через build_exe.bat — он вкладывает движок внутрь.")
        try:
            import tkinter.messagebox as mb
            root = tkinter.Tk(); root.withdraw()
            mb.showerror("HaswellProxy", msg)
            root.destroy()
        except Exception:
            pass
        sys.exit(msg)
    spec = importlib.util.spec_from_file_location("proxyhop_engine", ENGINE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ENGINE = load_engine()


def load_dns_module():
    """dns_servers.py лежит рядом с движком (или внутри exe)."""
    path = os.path.join(RES_DIR, "dns_servers.py")
    spec = importlib.util.spec_from_file_location("proxyhop_dns", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


DNSMOD = load_dns_module()


def load_finder_module():
    path = os.path.join(RES_DIR, "amnezia_finder.py")
    spec = importlib.util.spec_from_file_location("proxyhop_amnezia", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


AMFIND = load_finder_module()


def load_module(name, filename):
    path = os.path.join(RES_DIR, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


try:
    GEO = load_module("haswell_geo", "geoip.py")
except Exception:
    GEO = None
try:
    RELAY = load_module("haswell_relay", "relay_proxy.py")
except Exception:
    RELAY = None
try:
    SHARE = load_module("haswell_share", "share_card.py")
except Exception:
    SHARE = None
try:
    ALOOKUP = load_module("haswell_alookup", "amnezia_lookup.py")
except Exception:
    ALOOKUP = None
try:
    PORTFWD = load_module("haswell_portfwd", "portforward.py")
except Exception:
    PORTFWD = None


# ============================================================================
# Стиль и палитра
# ============================================================================

class C:
    bg0 = "#0c0f17"
    bg1 = "#111625"
    bg2 = "#161d31"
    bg2b = "#1a2340"
    bg3 = "#202b4d"
    bg4 = "#28365f"
    line = "#26345a"
    line2 = "#334469"
    tx0 = "#f2f6ff"
    tx1 = "#a7b6d8"
    tx2 = "#6b7da5"
    acc = "#4cf3ff"
    acc2 = "#a78bfa"
    acc3 = "#f472b6"
    acc4 = "#34d399"
    ok = "#4ade80"
    warn = "#facc15"
    bad = "#fb7185"
    slow = "#fb923c"


def make_icon_png(path, size=64):
    """Рисует иконку программы (сеть/прыжок) без внешних зависимостей."""
    try:
        from PIL import Image, ImageDraw
        img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        r = size // 5
        d.rounded_rectangle([1, 1, size - 2, size - 2], radius=r, outline="#2a3b55", width=max(2, size // 24))
        # три точки и пунктирная траектория «прыжка»
        pts = [(14, size - 18), (size // 2, size // 2 + 2), (size - 14, 16)]
        for i in range(len(pts) - 1):
            x1, y1 = pts[i]; x2, y2 = pts[i + 1]
            steps = 8
            for s in range(steps):
                if s % 2:
                    continue
                t1, t2 = s / steps, (s + 1) / steps
                d.line([(x1 + (x2 - x1) * t1, y1 + (y2 - y1) * t1),
                        (x1 + (x2 - x1) * t2, y1 + (y2 - y1) * t2)], fill="#4a5d7d", width=2)
        for i, (x, y) in enumerate(pts):
            col = "#22d3ee" if i == 0 else ("#67e8f9" if i == 1 else "#818cf8")
            rr = 5 if i != 1 else 6
            d.ellipse([x - rr, y - rr, x + rr, y + rr], fill=col)
        img.save(path)
        return path
    except Exception:
        return None


# ============================================================================
# Amnezia-интеграция (парсинг конфигов + пинг)
# ============================================================================

def _b64_pad(s):
    s = s.strip().replace("\n", "").replace("\r", "")
    if s.startswith("vpn://"):
        s = s[6:]
    s = s.replace("-", "+").replace("_", "/")
    return s + "=" * (-len(s) % 4)


def decode_amnezia_uri(text):
    """vpn://... → dict (best effort по формату Amnezia 2.x)."""
    import base64, zlib
    raw = base64.b64decode(_b64_pad(text))
    for attempt in ("zlib", "raw"):
        try:
            data = zlib.decompress(raw) if attempt == "zlib" else raw
            obj = json.loads(data.decode("utf-8", "replace"))
            if isinstance(obj, dict):
                return obj
        except Exception:
            continue
    raise ValueError("не удалось разобрать vpn:// (формат новее, чем поддерживается)")


def parse_amnezia_conf(path):
    """Любой файл Amnezia: .vpn / .conf / .json / текст vpn:// → dict."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read().strip()
    if text.startswith("{"):
        return json.loads(text)
    if "vpn://" in text:
        idx = text.index("vpn://")
        frag = text[idx:].split()[0].strip()
        return decode_amnezia_uri(frag)
    raise ValueError("не похоже на конфиг Amnezia (нет ни JSON, ни vpn://)")


def amnezia_servers_from_conf(conf):
    """Достаём список серверов с host/port/протоколом из разных версий формата."""
    out = []
    containers = conf.get("containers") or []
    servers = conf.get("servers") or []

    def proto_of(c):
        c = (c or "").lower()
        if "amneziawg" in c:
            return "amneziawg"
        if "wireguard" in c or c == "wg":
            return "wireguard"
        if "openvpn" in c:
            return "openvpn"
        if "xray" in c or "vless" in c or "vmess" in c or "reality" in c:
            return "xray"
        if "cloak" in c:
            return "cloak"
        if "shadowsocks" in c or "ss" == c:
            return "shadowsocks"
        if "mtproto" in c or "telegram" in c:
            return "mtproto"
        return c or "?"

    def port_of(cont):
        for key in ("port", "server_port", "Port"):
            if key in cont and str(cont[key]).isdigit():
                return int(cont[key])
        inner = cont.get("awg") or cont.get("wireguard") or {}
        if isinstance(inner, dict):
            p = inner.get("port") or inner.get("server_port")
            if str(p).isdigit():
                return int(p)
        if "openvpn" in " ".join(str(k) for k in cont.keys()):
            return 443
        return 443

    if containers:
        for cont in containers:
            name = cont.get("container") or ""
            host = (cont.get("hostName") or "").strip()
            if not host:
                continue
            out.append({"host": host, "port": port_of(cont), "proto": proto_of(name),
                        "label": "%s · %s" % (host, proto_of(name))})
    elif servers:
        for s in servers:
            host = (s.get("hostName") or s.get("host") or "").strip()
            if not host:
                continue
            port = s.get("port") or 443
            try:
                port = int(port)
            except Exception:
                port = 443
            proto = (s.get("protocol") or "?")
            out.append({"host": host, "port": port, "proto": proto,
                        "label": "%s · %s" % (host, proto)})
    return out


def tcp_ping(host, port=443, timeout=2.0):
    """Возвращает (ms, None) или (None, 'ошибка')."""
    import socket
    t0 = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        if not infos:
            return None, "DNS"
        af, socktype, proto, _, sa = infos[0]
        s = socket.socket(af, socktype, proto)
        s.settimeout(timeout)
        s.connect(sa)
        ms = (time.perf_counter() - t0) * 1000.0
        s.close()
        return round(ms, 1), None
    except socket.timeout:
        return None, "таймаут"
    except Exception as e:
        return None, str(e)[:40]


# ============================================================================
# Движок в отдельном потоке
# ============================================================================

class EngineController:
    def __init__(self, cfg):
        self.cfg = cfg
        self.loop = None
        self.thread = None
        self.thread_asyncio = None
        self.dispatcher = None
        self.cache = None
        self.proxies = []
        self.servers = []
        self.srv = None
        self.admin = None
        self.reval_task = None
        self.proxy_test_task = None
        self.running = False
        self.started_at = 0.0
        self.log_sink = None

    # ---------- запуск/остановка ----------
    def start(self):
        if self.running:
            return
        import asyncio

        # Занятый порт — это не «движок сломался», а «копия уже запущена»
        # или «порт держит другая программа»: проверяем заранее и говорим понятно.
        ENGINE.check_ports(self.cfg)

        self.loop = asyncio.new_event_loop()
        ready = threading.Event()
        err_box = {}

        def runner():
            asyncio.set_event_loop(self.loop)
            try:
                self.loop.run_until_complete(self._boot())
                ready.set()
                self.loop.run_forever()
            except ENGINE.PortBusy as e:
                err_box["port_busy"] = e
                ready.set()
            except Exception:
                err_box["error"] = traceback.format_exc()
                ready.set()
            finally:
                try:
                    self.loop.close()
                except Exception:
                    pass

        self.thread = threading.Thread(target=runner, daemon=True, name="haswell-engine")
        self.thread.start()
        ready.wait(15)
        if "port_busy" in err_box:
            raise err_box["port_busy"]
        if "error" in err_box:
            raise RuntimeError(err_box["error"])
        self.running = True
        self.started_at = time.time()

    async def _boot(self):
        import asyncio
        cfg = self.cfg
        self.proxies = []
        for i, spec in enumerate(cfg.get("proxies") or []):
            try:
                self.proxies.append(ENGINE.Proxy(spec, i))
            except Exception:
                pass
        self.servers = []
        for i, spec in enumerate(cfg.get("amnezia_servers") or []):
            try:
                srv = ENGINE.Proxy({"type": "socks5", "host": spec.get("host", ""),
                                    "port": int(spec.get("socks_port", 1080)),
                                    "label": spec.get("label") or spec.get("host")}, i)
                srv.wg_ping = spec.get("ping_ms")
                srv.proto = spec.get("proto")
                srv.enabled = bool(spec.get("enabled", True))
                self.servers.append(srv)
            except Exception:
                pass
        self.cache = ENGINE.RouteCache()
        self.dispatcher = ENGINE.Dispatcher(cfg, self.proxies + self.servers, self.cache, {})

        h = cfg["listen_host"]
        try:
            self.srv = await asyncio.start_server(self.dispatcher.handle_connect, h,
                                                  cfg["proxy_port"], limit=65536)
        except OSError as e:
            raise ENGINE.PortBusy(cfg["proxy_port"], ours=bool(ENGINE.admin_status(cfg["admin_port"]))) from e
        try:
            self.admin = await asyncio.start_server(
                ENGINE.make_admin_app(cfg, self.dispatcher, self.cache), h, cfg["admin_port"],
                limit=65536)
        except OSError as e:
            raise ENGINE.PortBusy(cfg["admin_port"]) from e
        self.reval_task = asyncio.create_task(ENGINE.revalidator(self.dispatcher, self.cache))
        self.proxy_test_task = asyncio.create_task(self._background_proxy_tests())
        asyncio.create_task(self.srv.serve_forever())
        asyncio.create_task(self.admin.serve_forever())

    async def _background_proxy_tests(self):
        import asyncio
        while True:
            await asyncio.sleep(10 ** 9)

    def stop(self):
        if not self.running:
            return
        try:
            self.loop.call_soon_threadsafe(self.loop.stop)
        except Exception:
            pass
        try:
            self.thread.join(5)
        except Exception:
            pass
        self.thread = None
        self.loop = None
        self.running = False

    # ---------- очередь задач в цикл движка ----------
    def submit(self, coro_or_fn):
        import asyncio
        if not self.running:
            return None
        return asyncio.run_coroutine_threadsafe(coro_or_fn(), self.loop)

    def submit_fn(self, fn):
        """Выполнить синхронную функцию в потоке движка (для Proxy и т.п.)."""
        if not self.running:
            return
        self.loop.call_soon_threadsafe(fn)

    # ---------- операции ----------
    def test_proxies(self, done_cb):
        import asyncio
        async def job():
            await ENGINE.test_all(self.proxies + self.servers)
        fut = self.submit(job)
        if fut:
            fut.add_done_callback(lambda f: done_cb())
        else:
            done_cb()

    def test_one(self, proxy, done_cb):
        import asyncio
        async def job():
            ok, info = await ENGINE.test_proxy(proxy)
            done_cb(ok, info)
        fut = self.submit(job)
        if not fut:
            done_cb(False, "движок остановлен")

    def add_proxy(self, spec, done_cb):
        if not self.running:
            done_cb(False)
            return
        def add():
            try:
                p = ENGINE.Proxy(spec, len(self.proxies))
                self.proxies.append(p)
                self.dispatcher.proxies = self.proxies + self.servers
                done_cb(True, p)
            except Exception as e:
                done_cb(False, str(e))
        self.loop.call_soon_threadsafe(add)

    def remove_proxy(self, label, done_cb):
        def rm():
            self.proxies[:] = [p for p in self.proxies if p.label != label]
            self.dispatcher.proxies = self.proxies + self.servers
            done_cb()
        self.loop.call_soon_threadsafe(rm)

    def status_snapshot(self, done_cb):
        def snap():
            d = self.dispatcher
            if not d:
                done_cb(None)
                return
            data = {
                "proxies": [{"label": p.label, "type": p.type, "alive": p.ok,
                             "ping": p.ping_median(), "fails": p.fails, "wins": p.wins,
                             "err": p.last_err} for p in self.proxies],
                "servers": [{"label": p.label, "alive": p.ok, "ping": p.ping_median(),
                             "proto": getattr(p, "proto", ""), "wins": p.wins,
                             "err": p.last_err, "enabled": getattr(p, "enabled", True)}
                            for p in self.servers],
                "routes": {ds: e.snapshot() for ds, e in self.cache.entries.items()},
                "wins": dict(d.strategy_wins),
            }
            done_cb(data)
        self.loop.call_soon_threadsafe(snap)

    def diag(self, host, done_cb):
        import asyncio
        async def job():
            result = []
            hello = ENGINE.build_client_hello(host)
            sni = ENGINE.parse_sni(hello)
            rng = (sni[1], sni[2]) if sni else None
            for kind, detail in self.dispatcher.candidate_order(host):
                label = detail.label if kind == "proxy" else (detail or "нет")
                t0 = time.perf_counter()
                try:
                    r = await ENGINE.Dispatcher.attempt(self.dispatcher, kind, detail, host, 443, hello, rng)
                    result.append({"ok": True, "kind": kind, "label": str(label), "ms": r[3]})
                    try:
                        r[1].close()
                    except Exception:
                        pass
                except ENGINE.AttemptFailed as e:
                    result.append({"ok": False, "kind": kind, "label": str(label), "reason": e.reason})
            done_cb(host, result)
        fut = self.submit(job)
        if not fut:
            done_cb(host, [])


# ============================================================================
# Тема ttk
# ============================================================================

def setup_theme(root):
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass

    base_font = tkfont.nametofont("TkDefaultFont")
    family = "Segoe UI" if sys.platform.startswith("win") else base_font.actual("family")
    base_font.configure(family=family, size=10)
    for name, size in (("TkTextFont", 10), ("TkHeadingFont", 10), ("TkMenuFont", 10)):
        try:
            tkfont.nametofont(name).configure(family=family, size=size)
        except Exception:
            pass

    st = style
    st.configure(".", background=C.bg1, foreground=C.tx0, fieldbackground=C.bg2,
                 bordercolor=C.line, lightcolor=C.line, darkcolor=C.line,
                 troughcolor=C.bg2, focuscolor=C.acc, selectbackground=C.bg3,
                 selectforeground=C.tx0, insertcolor=C.tx0, font=(family, 10))
    st.configure("TFrame", background=C.bg1)
    st.configure("Card.TFrame", background=C.bg2)
    st.configure("TLabel", background=C.bg1, foreground=C.tx0)
    st.configure("Card.TLabel", background=C.bg2, foreground=C.tx0)
    st.configure("Sub.TLabel", background=C.bg1, foreground=C.tx1, font=(family, 9))
    st.configure("SubCard.TLabel", background=C.bg2, foreground=C.tx1, font=(family, 9))
    st.configure("H1.TLabel", background=C.bg0, foreground=C.tx0, font=(family, 17, "bold"))
    st.configure("H2.TLabel", background=C.bg2, foreground=C.tx0, font=(family, 11, "bold"))
    st.configure("TButton", background=C.bg3, foreground=C.tx0, borderwidth=0,
                 focusthickness=0, padding=(14, 8))
    st.map("TButton",
           background=[("active", "#243356"), ("disabled", C.bg2)],
           foreground=[("disabled", C.tx2)])
    st.configure("Accent.TButton", background="#8b5cf6", foreground="#ffffff",
                 font=(family, 10, "bold"), padding=(16, 9), borderwidth=0)
    st.map("Accent.TButton",
           background=[("active", "#a78bfa"), ("pressed", "#7c3aed")])
    st.configure("Danger.TButton", background="#3b1f2b", foreground="#fda4af")
    st.map("Danger.TButton", background=[("active", "#552a3b")])
    st.configure("Small.TButton", padding=(9, 5), font=(family, 9))
    st.configure("Accent2.TButton", background="#06b6d4", foreground="#ffffff",
                 font=(family, 10, "bold"), padding=(14, 8),
                 borderwidth=0, focusthickness=0)
    st.map("Accent2.TButton",
           background=[("active", "#0891b2"), ("pressed", "#0e7490")],
           foreground=[("disabled", "#94a3b8")])
    st.configure("TRadiobutton", background=C.bg2, foreground=C.tx0)
    st.map("TRadiobutton", background=[("active", C.bg2)])
    st.configure("TCheckbutton", background=C.bg2, foreground=C.tx0)
    st.map("TCheckbutton", background=[("active", C.bg2)])
    st.configure("TSwitch.TCheckbutton", background=C.bg2, foreground=C.tx0)
    st.configure("TEntry", fieldbackground=C.bg3, foreground=C.tx0, insertcolor=C.tx0,
                 bordercolor=C.line, padding=6)
    st.configure("TCombobox", fieldbackground=C.bg3, background=C.bg3, foreground=C.tx0,
                 arrowcolor=C.tx1, bordercolor=C.line, padding=5)
    st.map("TCombobox", fieldbackground=[("readonly", C.bg3)])
    st.configure("TNotebook", background=C.bg0, borderwidth=0, tabmargins=(0, 0, 0, 0))
    st.configure("TNotebook.Tab", background=C.bg0, foreground=C.tx1, padding=(16, 9),
                 font=(family, 10))
    st.map("TNotebook.Tab",
           background=[("selected", C.bg2)],
           foreground=[("selected", C.acc)])
    st.configure("Treeview", background=C.bg2, fieldbackground=C.bg2, foreground=C.tx0,
                 rowheight=26, borderwidth=0, font=(family, 9))
    st.configure("Treeview.Heading", background=C.bg1, foreground=C.tx1,
                 font=(family, 9, "bold"), borderwidth=0, padding=(8, 6))
    st.map("Treeview.Heading", background=[("active", C.bg1)])
    st.map("Treeview", background=[("selected", C.bg3)],
           foreground=[("selected", C.tx0)])
    st.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])  # без рамок
    st.configure("TProgressbar", background=C.acc, troughcolor=C.bg3, borderwidth=0,
                 thickness=6)

    # аккуратные скроллбары без кнопок-стрелок
    for orient in ("Vertical", "Horizontal"):
        st.layout("Slim.%s.TScrollbar" % orient, [
            (orient.lower() + ".trough", {"sticky": "nswe", "children": [
                (orient.lower() + ".thumb", {"expand": "1", "sticky": "nswe"})
            ]})
        ])
    st.configure("Slim.Vertical.TScrollbar", background=C.bg3, troughcolor=C.bg2,
                 bordercolor=C.bg2, arrowcolor=C.tx2, borderwidth=0, width=10)
    st.map("Slim.Vertical.TScrollbar", background=[("active", "#2a3b57")])
    st.configure("Slim.Horizontal.TScrollbar", background=C.bg3, troughcolor=C.bg2,
                 bordercolor=C.bg2, arrowcolor=C.tx2, borderwidth=0)
    st.configure("TSeparator", background=C.line)
    return style


# ============================================================================
# Вспомогательные виджеты
# ============================================================================

class Scroll(tk.Frame):
    """Прокручиваемый контейнер на Canvas."""

    def __init__(self, master, bg=C.bg1, **kw):
        super().__init__(master, bg=bg, **kw)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0)
        self.vsb = ttk.Scrollbar(self, orient="vertical", style="Slim.Vertical.TScrollbar", command=self.canvas.yview)
        self.inner = tk.Frame(self.canvas, bg=bg)
        self._win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.vsb.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.vsb.pack(side="right", fill="y")
        self.inner.bind("<Configure>", self._on_inner)
        self.canvas.bind("<Configure>", self._on_canvas)
        self.canvas.bind_all("<MouseWheel>", self._wheel, add="+")

    def _on_inner(self, _):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas(self, e):
        self.canvas.itemconfigure(self._win, width=e.width)

    def _wheel(self, e):
        try:
            if self.canvas.winfo_ismapped():
                self.canvas.yview_scroll(int(-1 * (e.delta / 120)), "units")
        except Exception:
            pass


class Card(tk.Frame):
    """Карточка с заголовком и содержимым."""

    def __init__(self, master, title=None, sub=None):
        super().__init__(master, bg=C.bg2, highlightbackground=C.line,
                         highlightthickness=1, bd=0)
        self.body = tk.Frame(self, bg=C.bg2)
        pad = dict(padx=14, pady=12)
        if title:
            head = tk.Frame(self, bg=C.bg2)
            head.pack(fill="x", padx=14, pady=(12, 0))
            tk.Label(head, text=title, bg=C.bg2, fg=C.tx0,
                     font=("Segoe UI", 11, "bold")).pack(anchor="w")
            if sub:
                tk.Label(head, text=sub, bg=C.bg2, fg=C.tx1,
                         font=("Segoe UI", 9)).pack(anchor="w")
        self.body.pack(fill="both", expand=True, **pad)


def badge(parent, text, color, bg=None):
    f = tk.Frame(parent, bg=bg or C.bg3)
    dot = tk.Label(f, text="●", fg=color, bg=bg or C.bg3, font=("Segoe UI", 9))
    dot.pack(side="left", padx=(8, 2), pady=3)
    tk.Label(f, text=text, fg=C.tx0 if color != C.tx2 else C.tx1,
             bg=bg or C.bg3, font=("Segoe UI", 9)).pack(side="left", padx=(0, 9))
    return f


# ============================================================================
# Главное окно
# ============================================================================

class App(tk.Tk):
    def __init__(self, cfg_path=CONFIG_PATH):
        super().__init__()
        self.cfg = ENGINE.load_config(cfg_path)
        self.cfg_path = cfg_path
        self.engine = EngineController(self.cfg)
        self.log_lines = []
        self.selftest = "--selftest-gui" in sys.argv

        self.title(APP_TITLE + "  ·  v" + VERSION)
        self.geometry("1180x780")
        self.minsize(980, 660)
        self.configure(bg=C.bg0)

        self._setup_icon()
        setup_theme(self)
        self._ui_queue = queue.Queue()
        self._build()
        self.after(100, self._ui_poll)
        self.after(300, self._prime_tables)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(120, self._autostart)
        self.after(700, self._refresh_loop)
        self.after(1500, self._log_hook)

        if self.selftest:
            self.after(900, lambda: self._take_screenshot("selftest_main.png"))
            self.after(1600, lambda: self._take_screenshot("selftest_proxies.png", self.tab_proxies))
            self.after(2400, lambda: self._take_screenshot("selftest_dns.png", self.tab_dns))
            self.after(3600, lambda: self._take_screenshot("selftest_amnezia.png", self.tab_amnezia))
            self.after(4300, lambda: self._take_screenshot("selftest_relay.png", self.tab_relay))
            self.after(4800, lambda: self._take_screenshot("selftest_settings.png", self.tab_settings))
            self.after(5800, self._selftest_share)
            self.after(7200, self._selftest_done)

    # ---------------- служебное ----------------
    def _setup_icon(self):
        ico = ICON_PATH
        if not os.path.exists(ico):
            make_icon_png(ico)
        try:
            if ico and os.path.exists(ico):
                self._icon_img = tk.PhotoImage(file=ico)
                self.iconphoto(True, self._icon_img)
        except Exception:
            pass

    def _selftest_share(self):
        """Selftest: открыть окно параметров и снять скриншот."""
        try:
            self._share_dialog()
            win = self.winfo_children()[-1]
            self.after(700, lambda: self._snap_window(win, "selftest_share.png"))
        except Exception as e:
            print("[selftest] share dialog: %s" % e)

    def _snap_window(self, win, name):
        try:
            import subprocess
            import shutil
            path = os.path.join(os.path.dirname(os.path.abspath(__file__)), name)
            if shutil.which("import"):
                subprocess.run(["import", "-window", "root", path], timeout=10)
            elif shutil.which("xwd"):
                subprocess.run("xwd -root | convert xwd:- png:" + path,
                               shell=True, timeout=10)
            print("[selftest] screenshot: %s" % path)
            win.destroy()
        except Exception as e:
            print("[selftest] snap: %s" % e)

    def _take_screenshot(self, name, tab=None):
        if tab is not None:
            self.nb.select(tab)
            self.update_idletasks()
            self.update()
        try:
            path = name if os.path.isabs(name) else os.path.join(HERE, name)
            if shutil.which("import"):
                os.system("import -window root '%s' 2>/dev/null" % path)
                print("[selftest] screenshot:", path)
        except Exception as e:
            print("[selftest] screenshot error:", e)

    def _selftest_done(self):
        print("[selftest] ok")
        try:
            self.engine.stop()
        except Exception:
            pass
        self.destroy()

    def _on_close(self):
        try:
            self.engine.stop()
        except Exception:
            pass
        self.destroy()

    def _prime_tables(self):
        """Заполнить таблицы из конфига сразу при старте (иначе видно пустое место)."""
        try:
            self._fill_amnezia_table()
        except Exception as e:
            self.log("Не удалось заполнить таблицу Amnezia: %s" % e)

    def _autostart(self):
        self._start_engine()

    def _start_engine(self):
        """Запустить движок; занятый порт объяснить по-человечески, без трейсбека."""
        try:
            self.engine.start()
        except ENGINE.PortBusy as e:
            return self._on_port_busy(e)
        except Exception as e:
            self.log("ОШИБКА запуска движка: %s" % e)
            messagebox.showerror("HaswellProxy", "Не удалось запустить движок:\n%s" % e)
            return False

        self.log("Движок запущен на %s:%d" % (self.cfg["listen_host"], self.cfg["proxy_port"]))
        self.log("Админка: http://127.0.0.1:%d/status" % self.cfg["admin_port"])
        self._update_status_badges()
        return True

    def _on_port_busy(self, e):
        """Порт занят: либо наша вторая копия, либо чужая программа."""
        if e.ours:
            have = (" версии v%s" % e.version) if e.version else ""
            self.log("Движок не запущен: порт %d уже держит HaswellProxy%s." % (e.port, have))
            open_status = messagebox.askyesno(
                "HaswellProxy уже запущен",
                "HaswellProxy уже работает%s — порт %d занят этой копией.\n\n"
                "Второй раз запускать движок не нужно: обе копии писали бы в один порт.\n\n"
                "Открыть страницу статуса уже запущенной копии?" % (have, e.port))
            if open_status:
                webbrowser.open("http://127.0.0.1:%d/status" % self.cfg["admin_port"])
            self.log("Закройте лишнюю копию: крестик окна, значок в трее "
                     "или Диспетчер задач → HaswellProxy.exe.")
            return False

        pair = ENGINE.find_free_ports(self.cfg["proxy_port"], self.cfg["admin_port"])
        if not pair:
            self.log("Порты заняты чужими программами: %s." % e)
            messagebox.showerror(
                "HaswellProxy",
                "Порт %d занят другой программой, и свободных портов рядом нет.\n\n"
                "Освободите порт (закройте программу) или задайте другие порты "
                "в HaswellProxy.json → \"proxy_port\" и \"admin_port\"." % e.port)
            return False

        new_proxy, new_admin = pair
        take = messagebox.askyesno(
            "Порт занят",
            "Порт %d занят другой программой.\n\n"
            "Взять свободные порты: %d для прокси и %d для админки?\n\n"
            "Адреса PAC и настройки браузера поменяются на новый порт — "
            "программа покажет их в «Главной»." % (e.port, new_proxy, new_admin))
        if not take:
            self.log("Запуск отменён: порт %d занят. Освободите его или смените порты." % e.port)
            return False

        self.cfg["proxy_port"], self.cfg["admin_port"] = new_proxy, new_admin
        self._save_cfg()
        self.log("Порты сменены: прокси %d, админка %d." % (new_proxy, new_admin))
        try:
            self.engine.start()
        except Exception as err:
            self.log("ОШИБКА запуска движка: %s" % err)
            messagebox.showerror("HaswellProxy", "Не удалось запустить движок:\n%s" % err)
            return False
        self.log("Движок запущен на %s:%d" % (self.cfg["listen_host"], new_proxy))
        self._update_status_badges()
        return True

    # ---------------- построение интерфейса ----------------
    def _build(self):
        self._build_header()
        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=14, pady=(4, 12))

        self.tab_home = tk.Frame(self.nb, bg=C.bg0)
        self.tab_proxies = tk.Frame(self.nb, bg=C.bg0)
        self.tab_amnezia = tk.Frame(self.nb, bg=C.bg0)
        self.tab_dns = tk.Frame(self.nb, bg=C.bg0)
        self.tab_relay = tk.Frame(self.nb, bg=C.bg0)
        self.tab_settings = tk.Frame(self.nb, bg=C.bg0)
        self.nb.add(self.tab_home, text="Главная")
        self.nb.add(self.tab_proxies, text="Прокси")
        self.nb.add(self.tab_dns, text="DNS")
        self.nb.add(self.tab_amnezia, text="Amnezia VPN")
        self.nb.add(self.tab_relay, text="Общий прокси")
        self.nb.add(self.tab_settings, text="Настройки")

        self._build_home()
        self._build_proxies()
        self._build_dns()
        self._build_amnezia()
        self._build_relay()
        self._build_settings()

        self.nb.bind("<<NotebookTabChanged>>", self._on_tab_changed)

    def _build_header(self):
        head = tk.Frame(self, bg=C.bg0)
        head.pack(fill="x", padx=16, pady=(12, 6))

        left = tk.Frame(head, bg=C.bg0)
        left.pack(side="left")

        logo = tk.Canvas(left, width=46, height=46, bg=C.bg0, highlightthickness=0)
        logo.pack(side="left", padx=(0, 12))
        logo.create_oval(3, 3, 43, 43, outline=C.line2, width=1)
        logo.create_line(14, 32, 23, 17, fill=C.acc, width=2, arrow="last")
        logo.create_line(23, 17, 35, 28, fill=C.acc2, width=2, arrow="last")
        logo.create_line(35, 28, 14, 32, fill=C.acc3, width=2)
        logo.create_oval(9, 27, 19, 37, fill=C.acc3, outline="")
        logo.create_oval(18, 12, 28, 22, fill=C.acc, outline="")
        logo.create_oval(30, 23, 40, 33, fill=C.acc2, outline="")

        titles = tk.Frame(left, bg=C.bg0)
        titles.pack(side="left")
        tk.Label(titles, text="HaswellProxy", bg=C.bg0, fg=C.tx0,
                 font=("Segoe UI", 18, "bold")).pack(anchor="w")
        tk.Label(titles, text="Умный маршрут: напрямую · обход DPI · прокси · Amnezia",
                 bg=C.bg0, fg=C.tx2, font=("Segoe UI", 9)).pack(anchor="w")

        right = tk.Frame(head, bg=C.bg0)
        right.pack(side="right")
        self.badge_engine = badge(right, "движок", C.bad)
        self.badge_engine.pack(side="left", padx=3)
        self.badge_dpi = badge(right, "обход DPI: вкл", C.ok)
        self.badge_dpi.pack(side="left", padx=3)
        ttk.Button(right, text="■ Стоп", style="Danger.TButton",
                   command=self._toggle_engine).pack(side="left", padx=(10, 0))

        stripe = tk.Frame(self, bg=C.bg0, height=2)
        stripe.pack(fill="x")
        for i, col in enumerate((C.acc, C.acc2, C.acc3, C.acc4)):
            seg = tk.Frame(stripe, bg=col, height=2)
            seg.place(relx=i / 4.0, rely=0, relwidth=1 / 4.0, relheight=1)

    # ---------------- вкладка «Главная» ----------------
    def _build_home(self):
        body = tk.Frame(self.tab_home, bg=C.bg0)
        body.pack(fill="both", expand=True, padx=12, pady=(10, 10))

        # верхние быстрые действия
        quick = Card(body, "Быстрые действия")
        quick.pack(fill="x", pady=(0, 8))
        row = tk.Frame(quick.body, bg=C.bg2)
        row.pack(fill="x")

        ttk.Button(row, text="▶ Проверить прокси", style="Accent.TButton",
                   command=self._test_all).pack(side="left", padx=(0, 8))
        ttk.Button(row, text="Диагностика домена…",
                   command=self._diag_dialog).pack(side="left", padx=8)
        ttk.Button(row, text="Скопировать PAC-адрес",
                   command=self._copy_pac).pack(side="left", padx=8)
        ttk.Button(row, text="Открыть админку",
                   command=self._open_admin).pack(side="left", padx=8)

        # домены
        dom = Card(body, "Домены и маршруты",
                   "куда программа уже научилась ходить. Прямые домены сюда не попадают.")
        dom.pack(fill="both", expand=True, pady=(0, 8))

        cols = ("domain", "route", "ms", "age")
        self.tree_dom = self._make_tree(dom.body, cols, {
            "domain": ("Домен", 340, "w"),
            "route": ("Маршрут", 260, "w"),
            "ms": ("Задержка", 110, "e"),
            "age": ("Проверен", 130, "e"),
        })
        self.frm_tree_dom = self.tree_dom.master
        self.frm_tree_dom.pack(fill="both", expand=True)

        bot = tk.Frame(dom.body, bg=C.bg2)
        bot.pack(fill="x", pady=(8, 0))
        tk.Label(bot, text="Побед стратегий:", bg=C.bg2, fg=C.tx1,
                 font=("Segoe UI", 9)).pack(side="left")
        self.lbl_wins = tk.Label(bot, text="—", bg=C.bg2, fg=C.tx1, font=("Segoe UI", 9))
        self.lbl_wins.pack(side="left", padx=6)
        ttk.Button(bot, text="Забыть выбранный маршрут", style="Small.TButton",
                   command=self._forget_route).pack(side="right")
        ttk.Button(bot, text="Обновить PAC", style="Small.TButton",
                   command=self._regen_pac).pack(side="right", padx=6)

        # лог
        logc = Card(body, "Журнал")
        logc.pack(fill="x", pady=0)
        self.txt_log = tk.Text(logc.body, height=7, bg=C.bg0, fg=C.tx1, bd=0,
                               highlightthickness=1, highlightbackground=C.line,
                               insertbackground=C.tx0, font=("Consolas", 9), wrap="word")
        self.txt_log.pack(fill="both", expand=True)
        self.txt_log.configure(state="disabled")

    def _make_tree(self, parent, cols, spec, height=8):
        frame = tk.Frame(parent, bg=C.bg2)
        tree = ttk.Treeview(frame, columns=cols, show="headings", height=height)
        for c in cols:
            title, width, anchor = spec[c]
            tree.heading(c, text=title)
            tree.column(c, width=width, anchor=anchor, stretch=(c == "domain"))
        vsb = ttk.Scrollbar(frame, orient="vertical", style="Slim.Vertical.TScrollbar", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        tree.tag_configure("good", foreground=C.ok)
        tree.tag_configure("warn", foreground=C.warn)
        tree.tag_configure("bad", foreground=C.bad)
        tree.tag_configure("acc", foreground=C.acc)
        tree.tag_configure("zebra", background=C.bg2b)
        tree.tag_configure("zebra", background=C.bg2b)
        return tree

    # ---------------- вкладка «Прокси» ----------------
    def _build_proxies(self):
        top = Card(self.tab_proxies, "Пул прокси",
                   "SOCKS5 / HTTP. Прокси нужны только для сайтов, закрытых по IP или региону "
                   "(обход DPI работает без них).")
        top.pack(fill="x", padx=12, pady=(12, 8))

        form = tk.Frame(top.body, bg=C.bg2)
        form.pack(fill="x")
        self.e_proxy_type = ttk.Combobox(form, values=["socks5", "http"], width=9, state="readonly")
        self.e_proxy_type.set("socks5")
        self.e_proxy_type.pack(side="left", padx=(0, 6))
        self.e_proxy_host = ttk.Entry(form, width=26)
        self.e_proxy_host.pack(side="left", padx=4)
        self.e_proxy_port = ttk.Entry(form, width=7)
        self.e_proxy_port.pack(side="left", padx=4)
        self.e_proxy_user = ttk.Entry(form, width=14)
        self._placeholder(self.e_proxy_user, "логин")
        self.e_proxy_user.pack(side="left", padx=4)
        self.e_proxy_pass = ttk.Entry(form, width=14, show="•")
        self._placeholder(self.e_proxy_pass, "пароль")
        self.e_proxy_pass.pack(side="left", padx=4)
        ttk.Button(form, text="+ Добавить", style="Accent.TButton",
                   command=self._add_proxy).pack(side="left", padx=8)

        table = Card(self.tab_proxies, "Прокси и серверы Amnezia")
        table.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        self.tree_prox = self._make_tree(table.body, ("label", "type", "alive", "ping", "fails", "wins"),
                                         {"label": ("Сервер", 300, "w"),
                                          "type": ("Тип", 110, "w"),
                                          "alive": ("Состояние", 120, "w"),
                                          "ping": ("Пинг", 100, "e"),
                                          "fails": ("Сбои", 70, "e"),
                                          "wins": ("Побед", 70, "e")}, height=10)
        self.tree_prox.master.pack(fill="both", expand=True)

        btns = tk.Frame(table.body, bg=C.bg2)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text="▶ Проверить все", command=self._test_all).pack(side="left")
        ttk.Button(btns, text="Удалить выбранный", style="Danger.TButton",
                   command=self._remove_proxy).pack(side="left", padx=8)
        tk.Label(btns, text="двойной клик — проверить один сервер", bg=C.bg2, fg=C.tx2,
                 font=("Segoe UI", 9)).pack(side="right")
        self.tree_prox.bind("<Double-1>", self._test_selected_proxy)

    # ---------------- вкладка «Amnezia VPN» ----------------
    def _build_amnezia(self):
        top = Card(self.tab_amnezia, "AmneziaVPN",
                   "Автоматический импорт: программа сама ищет конфиги и добавляет серверы. "
                   "Или выберите файл вручную.")
        top.pack(fill="x", padx=12, pady=(12, 8))

        row = tk.Frame(top.body, bg=C.bg2)
        row.pack(fill="x")
        ttk.Button(row, text="Автоимпорт конфигов", style="Accent.TButton",
                   command=self._amnezia_autoimport).pack(side="left")
        ttk.Button(row, text="Выбрать файл…",
                   command=self._import_amnezia).pack(side="left", padx=8)
        ttk.Button(row, text="Запустить AmneziaVPN",
                   command=self._launch_amnezia).pack(side="left", padx=8)
        ttk.Button(row, text="Где взять конфиг",
                   command=self._amnezia_help).pack(side="left", padx=8)
        ttk.Button(row, text="+ Добавить сервер", style="Accent2.TButton",
                   command=self._add_amnezia_manual).pack(side="left", padx=(16, 0))

        self.amn_status = tk.Label(top.body, text="Серверы Amnezia не импортированы. Нажмите «Автоимпорт».",
                                   bg=C.bg2, fg=C.tx1, font=("Segoe UI", 9))
        self.amn_status.pack(anchor="w", pady=(10, 0))

        tbl = Card(self.tab_amnezia, "Серверы Amnezia",
                   "пинг по TCP до порта каждого сервера. Зелёные — рабочие и быстрые.")
        tbl.pack(fill="both", expand=True, padx=12, pady=(0, 8))
        self.tree_amn = self._make_tree(tbl.body, ("label", "proto", "country", "ping", "state"),
                                        {"label": ("Сервер", 250, "w"),
                                         "proto": ("Протокол", 100, "w"),
                                         "country": ("Страна", 210, "w"),
                                         "ping": ("Пинг (мс)", 90, "e"),
                                         "state": ("Статус", 230, "w")}, height=9)
        self.tree_amn.master.pack(fill="both", expand=True)

        btns = tk.Frame(tbl.body, bg=C.bg2)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text="Пинг всех серверов", command=self._ping_amnezia_all,
                   style="Accent.TButton").pack(side="left")
        ttk.Button(btns, text="Убрать выбранный",
                   style="Danger.TButton", command=self._remove_amnezia).pack(side="left", padx=8)

        note_text = ("Что умеет: автопоиск конфигов (vpn://, .vpn, .conf, .json), ручное "
                     "добавление по IP/ключу, определение страны по IP, пинг каждого сервера, "
                     "запуск клиента AmneziaVPN, выход для общего прокси (нужен SOCKS-порт).\n"
                     "Почему пинг может быть «—»: проверка идёт по TCP. AmneziaWG работает "
                     "по UDP (51820) — по TCP он молчит, это нормально: такой сервер "
                     "рабочий, просто пинг по TCP не виден. Туннель проверяйте по кнопке "
                     "«Проверить прокси» на главной.")
        note = tk.Label(tbl.body, justify="left", wraplength=860, bg=C.bg2, fg=C.tx2,
                        font=("Segoe UI", 9), text=note_text)
        note.pack(anchor="w", pady=(10, 0))

    def _amnezia_autoimport(self):
        """Автопоиск конфигов Amnezia и WireGuard/OpenVPN в типичных местах."""
        self.amn_status.configure(text="Ищу конфиги в папках Загрузки, Документы, AmneziaVPN…")

        def worker():
            try:
                servers, report = AMFIND.collect_auto()
            except Exception as e:
                self.ui(lambda: self.amn_status.configure(text="Ошибка автопоиска: %s" % e))
                return

            def apply():
                if not servers:
                    self.amn_status.configure(
                        text="Конфигов не найдено. Скачайте файл из Amnezia и нажмите «Выбрать файл…»")
                    self.log("Amnezia: конфигов не найдено")
                    return
                self.cfg.setdefault("amnezia_servers", [])
                known = {(s.get("host"), s.get("port")) for s in self.cfg["amnezia_servers"]}
                added = 0
                for s in servers:
                    if (s["host"], s["port"]) not in known:
                        s.setdefault("socks_port", 1080)
                        s["enabled"] = True
                        self.cfg["amnezia_servers"].append(s)
                        added += 1
                self._save_cfg()
                self._reload_amnezia_into_engine()
                self._fill_amnezia_table()
                self.amn_status.configure(
                    text="Автоимпорт: найдено %d серверов, добавлено %d (всего %d). Пингую…"
                         % (len(servers), added, len(self.cfg["amnezia_servers"])))
                for path, status in report:
                    self.log("Amnezia: %s → %s" % (os.path.basename(path), status))
                self._ping_amnezia_all()

            self.ui(apply)

        threading.Thread(target=worker, daemon=True).start()

    def _import_amnezia(self):
        path = filedialog.askopenfilename(
            title="Конфиг AmneziaVPN",
            filetypes=[("Конфиги Amnezia", "*.vpn *.conf *.json *.txt"), ("Все файлы", "*.*")])
        if not path:
            return
        try:
            conf = AMFIND.parse_amnezia_conf(path)
            servers = AMFIND.amnezia_servers_from_conf(conf)
        except Exception as e:
            messagebox.showerror("HaswellProxy", "Не удалось разобрать конфиг:\n%s" % e)
            return
        if not servers:
            messagebox.showwarning("HaswellProxy",
                                   "Файл прочитан, но серверов не нашлось.\n"
                                   "Попробуйте автоимпорт или пришлите этот файл — разберёмся.")
            return
        self.cfg.setdefault("amnezia_servers", [])
        known = {(s.get("host"), s.get("port")) for s in self.cfg["amnezia_servers"]}
        added = 0
        for sv in servers:
            if (sv["host"], sv["port"]) not in known:
                sv["enabled"] = True
                sv["socks_port"] = sv.get("socks_port", 1080)
                self.cfg["amnezia_servers"].append(sv)
                added += 1
        self._save_cfg()
        self._reload_amnezia_into_engine()
        self._fill_amnezia_table()
        self.amn_status.configure(
            text="Импортировано серверов: %d (всего %d). Нажимаю пинг." % (added, len(self.cfg["amnezia_servers"])))
        self.log("Amnezia: импортировано %d из %s" % (added, os.path.basename(path)))
        self._ping_amnezia_all()

    # ---------------- вкладка «Настройки» ----------------
    # ---------------- автопроверка DNS при заходе на вкладку ----------------
    def _on_tab_changed(self, _evt=None):
        try:
            if self.nb.select() == str(self.tab_dns):
                self._dns_autocheck()
        except Exception:
            pass

    def _dns_autocheck(self):
        self._dns_check_local()
        if getattr(self, "_dns_running", False):
            return
        self._dns_running = True
        self._dns_start_benchmark(first_run=True)

    # ---------------- вкладка «DNS» ----------------
    def _build_dns(self):
        top = Card(self.tab_dns, "DNS-серверы по компаниям",
                   "проверяются ВСЕ серверы и все их режимы (обычный, семейный, с блокировкой "
                   "рекламы). «DNS, мс» — минимум из 5 настоящих запросов, «Пинг, мс» — TCP:53, "
                   "как ping в консоли, DoH — когда UDP режут. «Потери» — сколько из 5 "
                   "запросов осталось без ответа: быстрый, но дырявый DNS провайдера "
                   "не выиграет у стабильного. Проверка стартует сама. "
                   "Кнопка «Сортировка» ставит наверх компании с самым низким пингом. "
                   "Ниже видно, какой DNS прописан в системе (обычно адрес роутера), какой DNS "
                   "реально отвечает — сервер провайдера — и кто ваш провайдер, с задержкой до него.")
        top.pack(fill="x", padx=12, pady=(12, 8))

        bar = tk.Frame(top.body, bg=C.bg2)
        bar.pack(fill="x")
        ttk.Button(bar, text="Проверить ещё раз", style="Accent.TButton",
                   command=lambda: self._dns_start_benchmark()).pack(side="left")
        ttk.Button(bar, text="Скопировать лучший как DNS",
                   command=self._dns_copy_best).pack(side="left", padx=8)

        ttk.Button(bar, text="DNS на ПК",
                   command=lambda: self._dns_check_local(force=True)).pack(side="left", padx=8)

        # Сортировка: по пингу (быстрые компании сверху) или как в списке
        self._dns_sort = getattr(self, "_dns_sort", "ping")
        self.btn_dns_sort = ttk.Button(bar, command=self._dns_toggle_sort)
        self.btn_dns_sort.pack(side="left")
        self._dns_sort_label()

        self.dns_progress = ttk.Progressbar(bar, mode="indeterminate", length=120)
        self._dns_progress_packed = False

        self.dns_status = tk.Label(top.body, text="Вкладка DNS: готово к проверке.",
                                   bg=C.bg2, fg=C.tx1, font=("Segoe UI", 9))
        self.dns_status.pack(anchor="w", pady=(10, 0))

        # какой DNS прописан в системе, какой DNS у провайдера и кто провайдер
        self._dns_local = []
        self.lbl_dns_local = tk.Label(top.body, text="DNS на этом компьютере: проверяю…",
                                      bg=C.bg2, fg=C.acc, font=("Segoe UI", 9),
                                      justify="left", anchor="w")
        self.lbl_dns_local.pack(anchor="w", fill="x", pady=(4, 0))

        tbl = Card(self.tab_dns, "Результаты",
                   "клик по компании — свернуть или развернуть её серверы. "
                   "Выберите сервер — ниже появится, как его подключить.")
        tbl.pack(fill="both", expand=True, padx=12, pady=(0, 8))

        self.tree_dns = self._make_tree(
            tbl.body, ("company", "country", "ip", "udp", "tcp", "loss", "doh", "state"),
            {"company": ("Компания / сервер", 280, "w"),
             "country": ("Страна", 90, "w"),
             "ip": ("IP", 135, "w"),
             "udp": ("DNS, мс", 70, "e"),
             "tcp": ("Пинг, мс", 70, "e"),
             "loss": ("Потери", 65, "e"),
             "doh": ("DoH, мс", 70, "e"),
             "state": ("Состояние", 210, "w")}, height=11)
        self.tree_dns.master.pack(fill="both", expand=True)
        self.tree_dns.bind("<Button-1>", self._dns_on_click)
        self.tree_dns.bind("<<TreeviewSelect>>", self._dns_show_details)

        self._dns_rows = {}
        self._dns_results = []
        self._dns_selected = None
        self._dns_open_groups = set(g.get("company", "") for g in DNSMOD.DNS_GROUPS)

        det = Card(self.tab_dns, "Как подключить",
                   "выберите сервер в таблице — здесь появятся адреса и настройки "
                   "для Windows, Android и роутера.")
        det.pack(fill="both", expand=True, padx=12, pady=(0, 8))

        self.txt_dns_info = tk.Text(det.body, height=9, bg=C.bg0, fg=C.tx1, bd=0,
                                    highlightthickness=1, highlightbackground=C.line,
                                    font=("Consolas", 9), wrap="word", padx=12, pady=10)
        self.txt_dns_info.pack(fill="both", expand=True)
        self._dns_set_info("Выберите сервер в таблице выше.")

        btns = tk.Frame(det.body, bg=C.bg2)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text="Скопировать IP", style="Small.TButton",
                   command=lambda: self._dns_copy_field("ip")).pack(side="left")
        ttk.Button(btns, text="Скопировать DoH", style="Small.TButton",
                   command=lambda: self._dns_copy_field("doh")).pack(side="left", padx=8)
        ttk.Button(btns, text="Скопировать DoT", style="Small.TButton",
                   command=lambda: self._dns_copy_field("dot")).pack(side="left")

    def _dns_set_info(self, text):
        widget = getattr(self, "txt_dns_info", None)
        if widget is None:
            return
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def _dns_on_click(self, event):
        """Клик по строке компании — свернуть/развернуть её серверы."""
        iid = self.tree_dns.identify_row(event.y)
        info = getattr(self, "_dns_rows", {}).get(iid)
        if not info or info[0] != "company":
            return
        company = info[1]
        if company in self._dns_open_groups:
            self._dns_open_groups.discard(company)
        else:
            self._dns_open_groups.add(company)
        self._dns_redraw()

    def _dns_check_local(self, force=False):
        """Узнаёт, какой DNS сейчас настроен на компьютере, и меряет до него задержку."""
        if getattr(self, "_dns_local_busy", False):
            return
        self._dns_local_busy = True
        lbl = getattr(self, "lbl_dns_local", None)
        if lbl is not None:
            lbl.configure(text="DNS на этом компьютере: проверяю…")

        def worker():
            try:
                report = DNSMOD.dns_report()
            except Exception as e:
                report = {"local": [], "resolver": None, "isp": None}
                self.log("DNS компьютера: не удалось проверить (%s)" % str(e)[:60])
            self.ui(lambda: self._dns_local_apply(report))

        threading.Thread(target=worker, daemon=True).start()

    def _dns_local_apply(self, report):
        self._dns_local_busy = False
        report = report or {}
        self._dns_local = report.get("local") or []
        self._dns_report = report

        lbl = getattr(self, "lbl_dns_local", None)
        if lbl is None:
            return
        lines = DNSMOD.dns_report_lines(report)
        if not lines:
            lines = ["DNS на этом компьютере: не удалось определить"]
        lbl.configure(text="\n".join(lines))
        for line in lines:
            self.log(line)
        self._dns_redraw()

    def _dns_local_ips(self):
        ips = set(r.get("ip") for r in getattr(self, "_dns_local", []) if r.get("ip"))
        resolver = (getattr(self, "_dns_report", None) or {}).get("resolver") or {}
        if resolver.get("ip"):
            ips.add(resolver["ip"])
        return ips

    def _dns_sort_label(self):
        """Надпись на кнопке сортировки: что включено сейчас."""
        mode = getattr(self, "_dns_sort", "ping")
        btn = getattr(self, "btn_dns_sort", None)
        if btn is not None:
            btn.configure(text=("Сортировка: по пингу ▲" if mode == "ping"
                                else "Сортировка: по списку"))

    def _dns_toggle_sort(self):
        """Переключает порядок: по возрастанию пинга ↔ исходный порядок компаний."""
        self._dns_sort = "list" if getattr(self, "_dns_sort", "ping") == "ping" else "ping"
        self._dns_sort_label()
        self._dns_redraw()
        self.log("DNS: сортировка %s" % ("по пингу (быстрые сверху)"
                                         if self._dns_sort == "ping" else "по списку"))

    def _dns_redraw(self):
        """Строит таблицу: компания → все её серверы (все режимы)."""
        tree = self.tree_dns
        tree.delete(*tree.get_children())
        self._dns_rows = {}
        results = getattr(self, "_dns_results", [])
        if not results:
            return

        best_i = DNSMOD.recommend(results)

        mode = getattr(self, "_dns_sort", "ping")
        # по пингу — компании с самым низким пингом сверху, молчащие в конце
        order, by_company = DNSMOD.order_companies(results, mode)

        for company in order:
            items = DNSMOD.order_servers(results, by_company[company], mode)
            bi = min(by_company[company], key=lambda i: DNSMOD.ping_key(results[i]))
            br = results[bi]
            is_open = company in self._dns_open_groups
            arrow = "▼" if is_open else "▶"
            local_ips = self._dns_local_ips()
            company_local = any(results[i]["ip"] in local_ips for i in items)
            state = self._dns_state_text(br, bi == best_i)
            if company_local:
                state += " · сейчас на ПК"
            vals = (u"%s %s" % (arrow, company),
                    br.get("country", ""), br["ip"],
                    self._ms_cell(br.get("ms")), self._ms_cell(br.get("tcp_ms")),
                    self._loss_cell(br.get("loss")),
                    self._ms_cell(br.get("doh_ms")),
                    state)
            iid = tree.insert("", "end", values=vals,
                              tags=(self._dns_tag(br, bi == best_i),))
            self._dns_rows[iid] = ("company", company, bi)

            if not is_open:
                continue
            for i in items:
                r = results[i]
                label = "    " + (r.get("short") or r["name"])
                kind = r.get("kind") or ""
                if kind:
                    label += "  · " + kind
                srv_state = self._dns_state_text(r, i == best_i)
                if r["ip"] in local_ips:
                    srv_state += " · сейчас на ПК"
                cid = tree.insert("", "end", values=(
                    label, "", r["ip"],
                    self._ms_cell(r.get("ms")), self._ms_cell(r.get("tcp_ms")),
                    self._loss_cell(r.get("loss")),
                    self._ms_cell(r.get("doh_ms")),
                    srv_state),
                    tags=(self._dns_tag(r, i == best_i),))
                self._dns_rows[cid] = ("server", company, i)

    def _dns_show_details(self, _evt=None):
        """Показывает, как подключить выбранный сервер на ПК, телефоне и роутере."""
        sel = self.tree_dns.selection()
        info = self._dns_rows.get(sel[0]) if sel else None
        if not info:
            return
        _kind, company, idx = info
        if idx >= len(self._dns_results):
            return
        r = self._dns_results[idx]
        src = {"doh": r.get("doh_url"), "dot": r.get("dot"), "kind": r.get("kind")}
        self._dns_selected = {"ip": r["ip"], "doh": src["doh"] or "",
                              "dot": src["dot"] or ""}

        name = r.get("short") or r["name"]
        kind = src.get("kind") or ""
        headline = "%s · %s" % (company, name)
        if kind:
            headline += "   (%s)" % kind

        lines = [headline, ""]
        lines.append("  IP-адрес         %s" % r["ip"])
        speed = []
        if r.get("ms") is not None:
            speed.append("DNS %.0f мс" % r["ms"])
        if r.get("tcp_ms") is not None:
            speed.append("пинг %.0f мс" % r["tcp_ms"])
        if r.get("doh_ms") is not None:
            speed.append("DoH %.0f мс" % r["doh_ms"])
        lines.append("  Скорость         %s" % (" · ".join(speed) or "нет ответа"))

        loss = r.get("loss")
        if loss is not None:
            lines.append("  Потери           %d%% (без ответа %d из 5 запросов)"
                         % (loss, round(5 * loss / 100.0)))
            if loss >= 50:
                lines.append("                   много потерь: часть запросов уйдёт в таймаут, "
                             "лучше взять сервер постабильнее")
            elif loss:
                lines.append("                   часть запросов теряется — это чувствуется "
                             "при открытии сайтов, сравнивайте с сервером без потерь")

        if src.get("doh"):
            lines.append("  DNS-over-HTTPS   %s" % src["doh"])
        if src.get("dot"):
            lines.append("  DNS-over-TLS     %s   (порт 853)" % src["dot"])
        if not src.get("doh") and not src.get("dot"):
            lines.append("  Шифрование       нет (только обычный DNS по UDP/TCP 53)")

        lines += ["", "Windows 11:  Параметры → Сеть и Интернет → DNS → «Вручную», адрес %s"
                  % r["ip"]]
        if src.get("doh"):
            lines.append("             «DNS через HTTPS» → вкл, шаблон выше")
        lines.append("Windows 10:  Сетевые подключения → IPv4 → DNS: %s" % r["ip"])
        if src.get("dot"):
            lines.append("Android 9+:  Настройки → Сеть → Частный DNS → %s" % src["dot"])
        else:
            lines.append("Android 9+:  в «Частном DNS» этот сервер не работает, "
                         "только IP в настройках Wi-Fi")
        lines.append("Роутер:      адрес %s в DHCP, применится ко всем устройствам" % r["ip"])

        self._dns_set_info("\n".join(lines))

    def _dns_copy_field(self, field):
        sel = getattr(self, "_dns_selected", None) or {}
        value = sel.get(field) or ""
        if not value:
            messagebox.showinfo("HaswellProxy", "У выбранного сервера этого поля нет.")
            return
        self.clipboard_clear()
        self.clipboard_append(value)
        self.log("DNS %s скопирован: %s" % (field, value))

    @staticmethod
    def _dns_state_text(r, is_best):
        loss = r.get("loss") or 0
        tail = ""
        if loss >= 50:
            tail = " · дырявый (%d%% потерь)" % loss
        elif loss:
            tail = " · потери %d%%" % loss

        if is_best:
            return "★ лучший сейчас" + tail
        if r["best"] is None:
            return (r.get("err") or "нет ответа")
        ms = r["best"]
        if ms < 80:
            state = "быстрый"
        elif ms < 300:
            state = "норма"
        else:
            state = "медленный"
        return state + tail

    def _dns_tag(self, r, is_best):
        if is_best:
            return "good"
        if r["best"] is None:
            return "bad"
        return "good" if r["best"] < 80 else ("warn" if r["best"] < 300 else "bad")

    @staticmethod
    def _ms_cell(value):
        return ("%.0f" % value) if value is not None else "—"

    @staticmethod
    def _loss_cell(value):
        if value is None:
            return "—"
        return "%d%%" % value if value else "0"

    def _dns_start_benchmark(self, first_run=False):
        if getattr(self, "_dns_busy", False):
            return
        self._dns_busy = True
        servers = DNSMOD.KNOWN_DNS
        companies = len(set(s.get("company", "") for s in servers))
        self.dns_status.configure(
            text="Проверяю %d серверов (%d компаний) — все режимы каждого…"
                 % (len(servers), companies))
        if not self._dns_progress_packed:
            self.dns_progress.pack(side="right", padx=8)
            self._dns_progress_packed = True
        self.dns_progress.start(12)
        self.tree_dns.delete(*self.tree_dns.get_children())
        for srv in servers:
            self.tree_dns.insert("", "end", values=(srv["name"], "", srv["ip"],
                                                    "…", "…", "…", "проверяю"))

        def worker():
            try:
                results = DNSMOD.benchmark_all(servers, timeout=1.3, workers=16,
                                               check_doh=True, rounds=3)
            except Exception as e:
                results = []
                self.ui(lambda: self.dns_status.configure(text="Ошибка проверки: %s" % e))
            self.ui(lambda: self._dns_apply(results))

        threading.Thread(target=worker, daemon=True).start()

    def _dns_apply(self, results):
        self.dns_progress.stop()
        if self._dns_progress_packed:
            self.dns_progress.pack_forget()
            self._dns_progress_packed = False
        self._dns_busy = False
        self._dns_results = results
        self._dns_redraw()

        best_i = DNSMOD.recommend(results)
        ok = sum(1 for r in results
                 if r.get("ms") is not None or r.get("tcp_ms") is not None
                 or r.get("doh_ms") is not None)
        blocked = sum(1 for r in results if r.get("ms") is None)
        if best_i is not None:
            b = results[best_i]
            ping = ("%.0f мс" % b["tcp_ms"]) if b.get("tcp_ms") is not None else "—"
            loss_note = (" , потери %d%%" % b["loss"]) if b.get("loss") else ""
            self.dns_status.configure(
                text="Готово: %d из %d отвечают. Лучший: %s — %s, DNS %.0f мс, пинг %s%s."
                     % (ok, len(results), b.get("company") or b["name"], b["ip"],
                        b["best"], ping, loss_note))
            self.log("DNS: лучший %s (%s) — %.0f мс"
                     % (b.get("company") or b["name"], b["ip"], b["best"]))
            if blocked:
                self.log("DNS: у %d из %d UDP не прошёл (фильтр или блокировка), "
                         "смотрите колонки «Пинг» и «DoH»" % (blocked, len(results)))
        else:
            self.dns_status.configure(text="Ни один DNS-сервер не ответил.")

    def _dns_copy_best(self):
        results = getattr(self, "_dns_results", [])
        if not results:
            messagebox.showinfo("HaswellProxy", "Сначала дождитесь окончания проверки.")
            return
        bi = DNSMOD.recommend(results)
        if bi is None:
            messagebox.showinfo("HaswellProxy", "Ни один сервер пока не ответил.")
            return
        b = results[bi]
        self.clipboard_clear()
        self.clipboard_append(b["ip"])
        messagebox.showinfo("HaswellProxy", "IP скопирован в буфер: %s\n\nКомпания: %s\n"
                                        "Вставьте его в настройки DNS системы или роутера."
                            % (b["ip"], b.get("company") or b["name"]))
        self.log("DNS-адрес скопирован: %s (%s)" % (b["ip"], b.get("company") or b["name"]))

    # ---------------- вкладка «Общий прокси» ----------------
    def _build_relay(self):
        wrap = Scroll(self.tab_relay, bg=C.bg0)
        wrap.pack(fill="both", expand=True)
        body = wrap.inner
        body.configure(bg=C.bg0)

        info = Card(body, "Общий прокси — для телефона, WhatsApp и Telegram",
                    "этот компьютер становится прокси-сервером. Трафик идёт: "
                    "телефон → HaswellProxy → сервер Amnezia → интернет.")
        info.pack(fill="x", pady=(2, 8))

        self.lan_ip = RELAY.get_lan_ip() if RELAY else "127.0.0.1"
        # Внешний IP больше не хардкодим: определяем сами в фоне.
        self.cfg.setdefault("share", {})
        self.detected_ip = str(self.cfg["share"].get("detected_ip") or "")
        self.detected_country = str(self.cfg["share"].get("detected_country") or "")
        self._ip_detecting = False
        self.relay_socks_port = int((self.cfg.get("relay") or {}).get("socks_port", 10808))
        self.relay_http_port = int((self.cfg.get("relay") or {}).get("http_port", 10809))
        self._relay_thread = None
        self._relay_loop = None
        self._relay_server = None

        grid = tk.Frame(info.body, bg=C.bg2)
        grid.pack(fill="x", pady=(10, 0))

        def row(r, label, value, color):
            tk.Label(grid, text=label, bg=C.bg2, fg=C.tx0, anchor="w",
                     font=("Segoe UI", 10, "bold")).grid(row=r, column=0, sticky="w", pady=4)
            tk.Label(grid, text=value, bg=C.bg2, fg=color, anchor="w",
                     font=("Consolas", 11)).grid(row=r, column=1, sticky="w", padx=(12, 0), pady=4)

        row(0, "IP в домашней сети:", self.lan_ip, C.acc)
        row(1, "Telegram → SOCKS5:", "%s : %d" % (self.lan_ip, self.relay_socks_port), C.acc2)
        row(2, "WhatsApp → HTTP:", "%s : %d" % (self.lan_ip, self.relay_http_port), C.acc3)

        pubrow = tk.Frame(grid, bg=C.bg2)
        pubrow.grid(row=3, column=0, columnspan=2, sticky="w", pady=(4, 0))
        tk.Label(pubrow, text="Внешний IP:", bg=C.bg2, fg=C.tx0, anchor="w",
                 font=("Segoe UI", 10, "bold")).pack(side="left")
        self.lbl_public_ip = tk.Label(
            pubrow, text=(self.detected_ip or "определяю…"), bg=C.bg2,
            fg=(C.acc if self.detected_ip else C.tx2), anchor="w",
            font=("Consolas", 11))
        self.lbl_public_ip.pack(side="left", padx=(12, 8))
        self.btn_detect_ip = ttk.Button(pubrow, text="Определить", style="Small.TButton",
                                        command=lambda: self._detect_public_ip(force=True))
        self.btn_detect_ip.pack(side="left")
        tk.Label(pubrow, text="(нужен только для телефона вне дома)", bg=C.bg2,
                 fg=C.tx2, font=("Segoe UI", 8)).pack(side="left", padx=(10, 0))

        btnrow = tk.Frame(info.body, bg=C.bg2)
        btnrow.pack(fill="x", pady=(14, 0))
        self.btn_relay = ttk.Button(btnrow, text="▶ Запустить общий прокси",
                                    style="Accent.TButton", command=self._toggle_relay)
        self.btn_relay.pack(side="left")
        ttk.Button(btnrow, text="◆ Параметры для телефона",
                   style="Accent2.TButton",
                   command=self._share_dialog).pack(side="left", padx=8)
        ttk.Button(btnrow, text="Открыть порты на роутере",
                   command=self._open_ports_dialog).pack(side="left", padx=0)
        ttk.Button(btnrow, text="Скопировать инструкцию",
                   command=self._copy_relay_instructions).pack(side="left", padx=8)

        self.lbl_relay_status = tk.Label(info.body, text="Прокси не запущен.",
                                         bg=C.bg2, fg=C.tx2, font=("Segoe UI", 9),
                                         anchor="w", justify="left")
        self.lbl_relay_status.pack(fill="x", pady=(10, 0))

        up = Card(body, "Выходы — через что пойдёт трафик телефона",
                  "выбирается автоматически среди живых по скорости.")
        up.pack(fill="x", pady=8)
        self.tree_relay_up = self._make_tree(up.body, ("label", "state", "ping"),
                                             {"label": ("Выход", 400, "w"),
                                              "state": ("Состояние", 150, "w"),
                                              "ping": ("Пинг", 90, "e")}, height=5)
        self.tree_relay_up.master.pack(fill="both", expand=True)
        br = tk.Frame(up.body, bg=C.bg2)
        br.pack(fill="x", pady=(8, 0))
        ttk.Button(br, text="Обновить выходы", style="Small.TButton",
                   command=self._refresh_relay_upstreams).pack(side="left")
        ttk.Button(br, text="Добавить серверы Amnezia", style="Small.TButton",
                   command=self._relay_from_amnezia).pack(side="left", padx=8)

        how = Card(body, "Пошаговая инструкция",
                   "телефон должен быть в той же Wi-Fi сети, что и этот компьютер.")
        how.pack(fill="both", expand=True, pady=(8, 4))
        self.txt_relay_how = tk.Text(how.body, height=16, bg=C.bg0, fg=C.tx1, bd=0,
                                     highlightthickness=1, highlightbackground=C.line,
                                     font=("Segoe UI", 9), wrap="word", padx=12, pady=10)
        self.txt_relay_how.pack(fill="both", expand=True)
        self._relay_refresh_how()

        # внешний IP определяем сразу при открытии программы — без кнопок
        self.after(400, lambda: self._detect_public_ip())

    def _relay_instructions(self):
        """Пошаговая инструкция с реальными данными этого прокси-сервера."""
        ip = self.lan_ip
        socks, http = self.relay_socks_port, self.relay_http_port
        pub = self._public_ip()

        tg_lan = SHARE.tg_link(ip, socks) if SHARE else "tg://socks"
        tg_pub = SHARE.tg_link(pub, socks) if (SHARE and pub) else ""

        lines = [
            "ШАГ 1. Запустить прокси",
            "  Нажмите «▶ Запустить общий прокси». Внизу должно стать «Прокси запущен».",
            "  Без живого сервера Amnezia с SOCKS-портом прокси не стартует — так и задумано:",
            "  трафик телефона никогда не пойдёт напрямую через домашний интернет.",
            "",
            "ШАГ 2. Telegram (SOCKS5)",
            "  Дома (телефон в той же Wi-Fi):",
            "     Тип: SOCKS5      Сервер: %s      Порт: %d" % (ip, socks),
            "  Настройки → Данные и память → Прокси → Добавить прокси → SOCKS5.",
            "  Или откройте с телефона готовую ссылку:",
            "     %s" % tg_lan,
            "",
            "ШАГ 3. WhatsApp (HTTP-прокси)",
            "  В самом WhatsApp настройки прокси нет. Нужна обёртка:",
            "     Every Proxy (F-Droid), Postern, NetGuard (premium) — или системный",
            "     прокси Android: Wi-Fi → нужная сеть → «Изменить» → Прокси → Вручную.",
            "  Данные нашего прокси:",
            "     Тип: HTTP / HTTPS (CONNECT)",
            "     Дома:     %s : %d" % (ip, http),
            "",
            "ШАГ 4. Проверить",
            "  Откройте в браузере телефона https://2ip.ru — там должен быть IP сервера",
            "  Amnezia, а не ваш домашний.",
            "",
            "Как идёт трафик",
            "  телефон → этот компьютер (HaswellProxy) → сервер Amnezia → интернет.",
            "  Прямого выхода нет: все соединения телефона уходят только в Amnezia.",
        ]

        if pub:
            lines += [
                "",
                "Телефон вне дома (через интернет)",
                "  Внешний IP определён: %s" % pub,
                "  Telegram: SOCKS5  %s : %d" % (pub, socks),
                "     %s" % tg_pub,
                "  WhatsApp: HTTP    %s : %d" % (pub, http),
                "  Нужен проброс TCP %d и %d на роутере — кнопка «Открыть порты"
                % (socks, http),
                "  на роутере» делает это через UPnP сама.",
            ]
        else:
            lines += [
                "",
                "Телефон вне дома (через интернет)",
                "  Внешний IP пока не определён — нажмите «Определить» выше.",
                "  После этого здесь появятся адреса и ссылка для подключения извне,",
                "  плюс нужен проброс TCP %d и %d на роутере." % (socks, http),
            ]

        lines += [
            "",
            "Безопасность",
            "  Если пробрасываете порты наружу — задайте логин и пароль SOCKS5",
            "  в настройках общего прокси, иначе им сможет воспользоваться кто угодно.",
        ]
        return "\n".join(lines)

    def _relay_refresh_how(self):
        """Перерисовывает текст инструкции (после смены IP или портов)."""
        widget = getattr(self, "txt_relay_how", None)
        if widget is None:
            return
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", self._relay_instructions())
        widget.configure(state="disabled")

    def _copy_relay_instructions(self):
        text = self._relay_instructions()
        self.clipboard_clear()
        self.clipboard_append(text)
        self.log("Инструкция для телефона скопирована в буфер обмена")
        messagebox.showinfo("HaswellProxy",
                            "Инструкция скопирована.\n\nОтправьте её себе в Telegram "
                            "и откройте на телефоне — все адреса и порты уже внутри.")

    # ---------------- внешний IP: определяется сам ----------------
    def _detect_public_ip(self, force=False):
        """Узнаёт внешний IP в фоне и обновляет подписи. force=True — перезапросить."""
        if getattr(self, "_ip_detecting", False):
            return
        if not force and self.detected_ip:
            return
        self._ip_detecting = True
        try:
            self.lbl_public_ip.configure(text="определяю…", fg=C.tx2)
            self.btn_detect_ip.configure(state="disabled")
        except Exception:
            pass

        def worker():
            info = None
            try:
                info = DNSMOD.get_my_ip(timeout=5.0)
            except Exception:
                info = None
            self.ui(lambda: self._apply_public_ip(info))

        threading.Thread(target=worker, daemon=True).start()

    def _apply_public_ip(self, info):
        self._ip_detecting = False
        try:
            self.btn_detect_ip.configure(state="normal")
        except Exception:
            pass

        if info and info.get("ip"):
            self.detected_ip = str(info["ip"])
            self.detected_country = str(info.get("country") or "")
            city = str(info.get("city") or "")
            label = self.detected_ip
            extra = ", ".join(x for x in (self.detected_country, city) if x)
            if extra:
                label += "  (%s)" % extra
            try:
                self.lbl_public_ip.configure(text=label, fg=C.acc)
            except Exception:
                pass

            share = self.cfg.setdefault("share", {})
            share["detected_ip"] = self.detected_ip
            share["detected_country"] = self.detected_country
            self._save_cfg()
            self.log("Внешний IP определён автоматически: %s" % self.detected_ip)
        else:
            try:
                self.lbl_public_ip.configure(
                    text="не удалось определить (нет интернета?)", fg=C.tx2)
            except Exception:
                pass
            self.log("Внешний IP определить не удалось — нажмите «Определить»")

        self._relay_refresh_how()

    def _relay_amnezia_ready(self):
        """Проверка ДО запуска: есть ли живой сервер Amnezia с SOCKS-портом."""
        servers = self.cfg.get("amnezia_servers") or []
        with_socks = [s for s in servers if s.get("socks_port") and s.get("host")]
        if not servers:
            messagebox.showwarning(
                "Нужен сервер Amnezia",
                "Сначала добавьте сервер Amnezia на вкладке «Amnezia VPN».\n\n"
                "Без него общий прокси не запустится: программа не пускает трафик "
                "напрямую через ваш домашний интернет.")
            return False
        if not with_socks:
            messagebox.showwarning(
                "У серверов Amnezia нет SOCKS-порта",
                "Серверы Amnezia есть, но у них не задан socks_port.\n\n"
                "На сервере Amnezia (на том же VPS) поднимите SOCKS5, затем укажите "
                "его порт в настройках сервера на вкладке «Amnezia VPN».\n\n"
                "Так трафик телефона пойдёт: телефон → этот компьютер → Amnezia → интернет.")
            return False
        return True

    def _toggle_relay(self):
        if self._relay_thread and self._relay_thread.is_alive():
            if self._relay_loop:
                self._relay_loop.call_soon_threadsafe(self._relay_loop.stop)
            self._relay_thread.join(3)
            self._relay_thread = None
            self.btn_relay.configure(text="▶ Запустить общий прокси")
            self.lbl_relay_status.configure(text="Прокси остановлен.", fg=C.tx2)
            self.log("Общий прокси остановлен.")
            return

        if not self._relay_amnezia_ready():
            return

        import asyncio
        self._relay_loop = asyncio.new_event_loop()
        self._relay_server = RELAY.Server(self.cfg, self.log) if hasattr(RELAY, "Server") else None
        if self._relay_server is None:
            # fallback: у модуля может быть другое имя класса
            self._relay_server = RELAY.RelayServer(self.cfg, log_fn=self.log)

        def run():
            asyncio.set_event_loop(self._relay_loop)
            try:
                self._relay_loop.run_until_complete(self._relay_server.refresh_upstreams())
                self._relay_loop.run_until_complete(self._relay_server.start())
                self.ui(self._relay_started)
                self._relay_loop.run_forever()
            except Exception as e:
                err = str(e)
                self.ui(lambda: self.lbl_relay_status.configure(
                    text="Ошибка запуска: %s" % err, fg=C.bad))

        self._relay_thread = threading.Thread(target=run, daemon=True)
        self._relay_thread.start()

    def _relay_started(self):
        st = self._relay_server.stats()
        self.btn_relay.configure(text="■ Остановить общий прокси")
        self.lbl_relay_status.configure(
            text="Прокси ЗАПУЩЕН · SOCKS5 %s:%d · HTTP %s:%d · клиентов: %d"
                 % (st["lan_ip"], st["socks_port"], st["lan_ip"], st["http_port"], st["conns"]),
            fg=C.ok)
        self._fill_relay_upstreams(st["upstreams"])
        self.log("Общий прокси запущен на %s" % st["lan_ip"])
        self._relay_tick()

    def _relay_tick(self):
        if not (self._relay_server and self._relay_thread and self._relay_thread.is_alive()):
            return
        st = self._relay_server.stats()
        self.lbl_relay_status.configure(
            text="Прокси ЗАПУЩЕН · SOCKS5 %s:%d · HTTP %s:%d · клиентов: %d"
                 % (st["lan_ip"], st["socks_port"], st["lan_ip"], st["http_port"], st["conns"]))
        self.after(3000, self._relay_tick)

    def _fill_relay_upstreams(self, ups):
        self.tree_relay_up.delete(*self.tree_relay_up.get_children())
        for u in ups:
            ping = "—" if u["ping"] is None else "%.0f" % u["ping"]
            self.tree_relay_up.insert("", "end",
                                      values=(u["label"], "жив" if u["ok"] else "лежит", ping),
                                      tags=("good" if u["ok"] else "bad",))

    def _refresh_relay_upstreams(self):
        if not (self._relay_server and self._relay_loop):
            messagebox.showinfo("HaswellProxy", "Сначала запустите общий прокси.")
            return
        import asyncio
        fut = asyncio.run_coroutine_threadsafe(
            self._relay_server.refresh_upstreams(), self._relay_loop)
        fut.add_done_callback(lambda f: self.ui(self._relay_refresh_done))

    def _relay_refresh_done(self):
        if self._relay_server:
            self._fill_relay_upstreams(self._relay_server.stats()["upstreams"])

    def _relay_from_amnezia(self):
        servers = self.cfg.get("amnezia_servers") or []
        if not servers:
            messagebox.showinfo("HaswellProxy",
                                "Сначала импортируйте конфиг Amnezia на вкладке «Amnezia VPN».")
            return
        relay = self.cfg.setdefault("relay", {})
        ups = relay.setdefault("upstreams", [])
        existing = {(u.get("host"), u.get("port")) for u in ups}
        added = 0
        for srv in servers:
            sp = srv.get("socks_port")
            if sp and (srv["host"], sp) not in existing:
                ups.append({"type": "socks5", "host": srv["host"], "port": int(sp),
                            "username": srv.get("socks_user", ""),
                            "password": srv.get("socks_pass", "")})
                added += 1
        self._save_cfg()
        self.log("Общий прокси: добавлено %d серверов Amnezia в выходы" % added)
        self._refresh_relay_upstreams()

    def _copy_relay_addresses(self):
        text = "SOCKS5: %s:%d | HTTP: %s:%d" % (
            self.lan_ip, self.relay_socks_port, self.lan_ip, self.relay_http_port)
        self.clipboard_clear()
        self.clipboard_append(text)
        self.log("Адреса скопированы: %s" % text)

    # ---------- внешний IP + share-сообщение ----------
    def _public_ip(self):
        """Внешний IP: ручной из настроек, иначе определённый автоматически."""
        relay = self.cfg.get("relay") or {}
        share = self.cfg.get("share") or {}
        manual = str(relay.get("public_ip") or share.get("public_ip") or "")
        if manual:
            return manual
        return str(getattr(self, "detected_ip", "") or
                   share.get("detected_ip") or "")

    def _share_dialog(self):
        """Окно «Параметры для быстрого подключения»."""
        if not SHARE:
            messagebox.showinfo("HaswellProxy", "Модуль share_card.py не найден.")
            return
        win = tk.Toplevel(self)
        win.title("Параметры для телефона")
        win.configure(bg=C.bg0)
        win.geometry("760x640")
        win.transient(self)

        head = tk.Frame(win, bg=C.bg0)
        head.pack(fill="x", padx=18, pady=(16, 6))
        tk.Label(head, text="Параметры для быстрого подключения", bg=C.bg0,
                 fg=C.tx0, font=("Segoe UI", 14, "bold"), anchor="w").pack(anchor="w")
        tk.Label(head, text="Отправьте это сообщение себе в Telegram — и откройте на телефоне.",
                 bg=C.bg0, fg=C.tx2, font=("Segoe UI", 9), anchor="w").pack(anchor="w")

        # строка с внешним IP
        iprow = tk.Frame(win, bg=C.bg0)
        iprow.pack(fill="x", padx=18, pady=(8, 0))
        tk.Label(iprow, text="Внешний IP:", bg=C.bg0, fg=C.tx1,
                 font=("Segoe UI", 9, "bold")).pack(side="left")
        var_ip = tk.StringVar(value=self._public_ip())
        ent = ttk.Entry(iprow, textvariable=var_ip, width=20, font=("Consolas", 11))
        ent.pack(side="left", padx=8)
        tk.Label(iprow, text="(определяется автоматически; можно вписать вручную)",
                 bg=C.bg0, fg=C.tx2, font=("Segoe UI", 8)).pack(side="left")

        box = tk.Text(win, bg=C.bg1, fg=C.tx1, bd=0, highlightthickness=1,
                      highlightbackground=C.line, font=("Consolas", 9),
                      wrap="word", padx=14, pady=12)
        box.pack(fill="both", expand=True, padx=18, pady=10)

        def regenerate(*_):
            txt = SHARE.message(var_ip.get().strip(), self.relay_socks_port,
                                self.relay_http_port, lan_ip=self.lan_ip,
                                country=getattr(self, "detected_country", ""))
            box.configure(state="normal")
            box.delete("1.0", "end")
            box.insert("1.0", txt)
            box.configure(state="disabled")
        var_ip.trace_add("write", regenerate)
        regenerate()

        btns = tk.Frame(win, bg=C.bg0)
        btns.pack(fill="x", padx=18, pady=(0, 16))

        def copy_msg():
            self.clipboard_clear()
            self.clipboard_append(box.get("1.0", "end").strip())
            self.log("Сообщение с параметрами скопировано в буфер обмена")

        def copy_link():
            link = SHARE.tg_link(var_ip.get().strip(), self.relay_socks_port)
            if not var_ip.get().strip():
                link = SHARE.tg_link(self.lan_ip, self.relay_socks_port)
            self.clipboard_clear()
            self.clipboard_append(link)
            self.log("Ссылка Telegram скопирована: %s" % link)

        ttk.Button(btns, text="Скопировать сообщение", style="Accent.TButton",
                   command=copy_msg).pack(side="left")
        ttk.Button(btns, text="Скопировать ссылку tg://socks",
                   command=copy_link).pack(side="left", padx=8)
        ttk.Button(btns, text="Закрыть",
                   command=win.destroy).pack(side="right")

        win.update_idletasks()
        try:
            x = self.winfo_rootx() + (self.winfo_width() - 760) // 2
            y = self.winfo_rooty() + 60
            win.geometry("+%d+%d" % (max(0, x), max(0, y)))
        except Exception:
            pass

    def _open_ports_dialog(self):
        """Проброс портов: через UPnP автоматически, иначе — инструкция."""
        ports = [self.relay_socks_port, self.relay_http_port]
        if not PORTFWD:
            messagebox.showinfo("HaswellProxy",
                                "Модуль portforward.py не найден.\n"
                                "Пробросьте порты %s вручную в настройках роутера." % ports)
            return
        self.log("Проверяю UPnP-роутер для проброса портов %s" % ports)

        def work():
            dev = PORTFWD.discover(timeout=3)
            if not dev:
                self.ui(lambda: self._ports_no_upnp())
                return
            results = []
            for port in ports:
                ok, msg = PORTFWD.add_mapping(port, self.lan_ip)
                results.append((port, ok, msg))
            self.ui(lambda: self._ports_done(dev, results))

        threading.Thread(target=work, daemon=True).start()

    def _ports_done(self, dev, results):
        lines = []
        all_ok = True
        for port, ok, msg in results:
            lines.append(("  ✓ " if ok else "  ✗ ") + str(port) + ": " + msg)
            all_ok = all_ok and ok
            self.log("UPnP порт %d: %s" % (port, msg))
        text = "Роутер %s\n\n%s\n\n" % (dev.get("router"), "\n".join(lines))
        if all_ok:
            text += ("Готово: телефон сможет подключаться по внешнему IP %s.\n"
                     "Проверка — нажмите «Параметры для телефона»." % self._public_ip())
        else:
            text += ("Не все порты открылись. Пробросьте вручную:\n\n" +
                     PORTFWD.manual_instructions(self.relay_socks_port, self.lan_ip))
        messagebox.showinfo("Проброс портов", text)

    def _ports_no_upnp(self):
        self.log("UPnP не найден — показываю ручную инструкцию")
        messagebox.showinfo(
            "Проброс портов",
            "Роутер не поддерживает UPnP (или он выключен).\n\n" +
            PORTFWD.manual_instructions(self.relay_socks_port, self.lan_ip))

    def _build_settings(self):
        wrap = Scroll(self.tab_settings, bg=C.bg0)
        wrap.pack(fill="both", expand=True)
        body = wrap.inner
        body.configure(bg=C.bg0)

        core = Card(body, "Основное")
        core.pack(fill="x", pady=(2, 10))
        r1 = tk.Frame(core.body, bg=C.bg2)
        r1.pack(fill="x")
        tk.Label(r1, text="Режим:", bg=C.bg2, fg=C.tx0, width=18, anchor="w").pack(side="left")
        self.var_mode = tk.StringVar(value=self.cfg.get("mode", "auto"))
        for val, label in (("auto", "Умный (рекомендую)"), ("direct", "Только напрямую"),
                           ("proxy", "Только через прокси")):
            ttk.Radiobutton(r1, text=label, value=val, variable=self.var_mode,
                            command=self._apply_mode).pack(side="left", padx=6)

        r2 = tk.Frame(core.body, bg=C.bg2)
        r2.pack(fill="x", pady=(8, 0))
        tk.Label(r2, text="Обход DPI:", bg=C.bg2, fg=C.tx0, width=18, anchor="w").pack(side="left")
        self.var_dpi = tk.BooleanVar(value=bool(self.cfg.get("dpi_engine", True)))
        ttk.Checkbutton(r2, text="встроенная фрагментация рукопожатия (без VPN и драйверов)",
                        variable=self.var_dpi, command=self._apply_dpi).pack(side="left")

        r3 = tk.Frame(core.body, bg=C.bg2)
        r3.pack(fill="x", pady=(8, 0))
        tk.Label(r3, text="PAC-файл:", bg=C.bg2, fg=C.tx0, width=18, anchor="w").pack(side="left")
        self.var_pac = tk.StringVar(value=self.cfg.get("pac_mode", "smart"))
        for val, label in (("smart", "Только проблемные домены"),
                           ("all", "Всё через программу")):
            ttk.Radiobutton(r3, text=label, value=val, variable=self.var_pac,
                            command=self._apply_pac).pack(side="left", padx=6)

        advanced = Card(body, "Тонкая настройка",
                        "значения по умолчанию подходят большинству. Меняйте, если понимаете зачем.")
        advanced.pack(fill="x", pady=10)
        grid = tk.Frame(advanced.body, bg=C.bg2)
        grid.pack(fill="x")
        self.adv_vars = {}
        items = [
            ("slow_direct_ms", "Считать медленным прямой ответ дольше (мс)", 200, 10000, 100),
            ("attempt_timeout_sec", "Таймаут одной попытки (с)", 1, 10, 0.5),
            ("tournament_budget_sec", "Бюджет подбора маршрута (с)", 4, 30, 1),
            ("split_delay_ms", "Пауза между кусками рукопожатия (мс)", 0, 100, 1),
            ("route_ttl_sec", "Доверять выученному маршруту (с)", 60, 7200, 60),
        ]
        for i, (key, label, lo, hi, step) in enumerate(items):
            tk.Label(grid, text=label, bg=C.bg2, fg=C.tx1, anchor="w").grid(
                row=i, column=0, sticky="w", pady=4)
            var = tk.DoubleVar(value=float(self.cfg.get(key, ENGINE.DEFAULT_CONFIG.get(key, 0))))
            self.adv_vars[key] = var
            sp = tk.Spinbox(grid, from_=lo, to=hi, increment=step, width=9,
                            textvariable=var, bg=C.bg3, fg=C.tx0, bd=0,
                            highlightthickness=1, highlightbackground=C.line,
                            buttonbackground=C.bg3, insertbackground=C.tx0)
            sp.grid(row=i, column=1, sticky="w", padx=10, pady=4)

        strategies = tk.Frame(advanced.body, bg=C.bg2)
        strategies.pack(fill="x", pady=(10, 0))
        tk.Label(strategies, text="Стратегии обхода DPI (порядок перебора):", bg=C.bg2,
                 fg=C.tx1, anchor="w").pack(anchor="w")
        self.strategy_vars = {}
        srow = tk.Frame(strategies, bg=C.bg2)
        srow.pack(anchor="w", pady=4)
        for s, desc in (("split_sni", "split по имени сайта"), ("split2", "split пополам"),
                        ("tlsrec", "пересборка TLS-записи"), ("split1", "split после 1 байта")):
            v = tk.BooleanVar(value=s in self.cfg.get("dpi_strategies", []))
            self.strategy_vars[s] = v
            ttk.Checkbutton(srow, text=desc, variable=v).pack(side="left", padx=(0, 14))

        btns = tk.Frame(body, bg=C.bg0)
        btns.pack(fill="x", pady=10)
        ttk.Button(btns, text="Сохранить настройки", style="Accent.TButton",
                   command=self._save_settings).pack(side="left")
        ttk.Button(btns, text="↺ Вернуть по умолчанию",
                   command=self._reset_settings).pack(side="left", padx=8)
        ttk.Button(btns, text="Открыть файл настроек",
                   command=self._open_cfg).pack(side="left", padx=8)

        about = Card(body, "О программе")
        about.pack(fill="x", pady=(0, 10))
        tk.Label(about.body, justify="left", wraplength=860, bg=C.bg2, fg=C.tx1,
                 font=("Segoe UI", 9), text=(
                     "HaswellProxy %s — одна программа: напрямую → обход DPI (фрагментация TLS-рукопожатия) "
                     "→ прокси с лучшим пингом. Работает без прав администратора и без драйверов.\n"
                     "Честно: фрагментация — это гонка с фильтрами провайдеров; если перестало работать, "
                     "обновите программу, смените порядок стратегий или добавьте zapret — они не конфликтуют.\n"
                     "Данные никуда не отправляются: всё, включая импорт Amnezia, происходит на вашем компьютере."
                 ) % VERSION).pack(anchor="w")

    def _placeholder(self, entry, text):
        entry.insert(0, text)
        entry.configure(foreground=C.tx2)

        def on_focus_in(_):
            if entry.get() == text:
                entry.delete(0, "end")
                entry.configure(foreground=C.tx0)

        def on_focus_out(_):
            if not entry.get():
                entry.insert(0, text)
                entry.configure(foreground=C.tx2)

        entry.bind("<FocusIn>", on_focus_in)
        entry.bind("<FocusOut>", on_focus_out)
        entry._placeholder = text

    def _entry_value(self, entry):
        v = entry.get().strip()
        if getattr(entry, "_placeholder", None) == v:
            return ""
        return v

    # ---------------- действия: движок/статус ----------------
    def _toggle_engine(self):
        if self.engine.running:
            self.engine.stop()
            if hasattr(self, "btn_power"):
                self.btn_power.configure(text="▶ Запустить")
            self.log("Движок остановлен.")
        else:
            started = self._start_engine()
            if started and hasattr(self, "btn_power"):
                self.btn_power.configure(text="■ Остановить")
        self._update_status_badges()

    def _update_status_badges(self):
        run = self.engine.running
        if hasattr(self, "badge_engine"):
            color = C.ok if run else C.bad
            for w in self.badge_engine.winfo_children():
                w.configure(fg=color)
            dpi = self.cfg.get("dpi_engine", True)
            for w in self.badge_dpi.winfo_children():
                w.configure(fg=C.ok if dpi else C.tx2)

    def _refresh_loop(self):
        try:
            if self.engine.running:
                self.engine.status_snapshot(self._apply_snapshot)
            self._update_status_badges()
        except Exception:
            pass
        self.after(1500, self._refresh_loop)

    def _apply_snapshot(self, data):
        if not data:
            return
        try:
            self._fill_proxy_table(data.get("proxies", []), data.get("servers", []))
            self._fill_domain_table(data.get("routes", {}))
            wins = ", ".join("%s: %d" % (k, v) for k, v in (data.get("wins") or {}).items())
            self.lbl_wins.configure(text=wins or "—")
        except Exception:
            pass

    def _fill_proxy_table(self, proxies, servers):
        tree = self.tree_prox
        cur = {tree.item(i, "values")[0]: i for i in tree.get_children()}
        rows = []
        for p in proxies:
            rows.append([p["label"], p["type"], "жив" if p["alive"] else "лежит",
                         ("%.0f" % p["ping"]) if p["ping"] is not None else "—",
                         str(p["fails"]), str(p["wins"])])
        for s in servers:
            rows.append(["◆ " + s["label"], s.get("proto") or "amnezia",
                         "жив" if s["alive"] else "лежит",
                         ("%.0f" % s["ping"]) if s["ping"] is not None else "—",
                         "0", str(s["wins"])])
        for r in rows:
            label = r[0]
            if label in cur:
                tree.item(cur[label], values=r)
            else:
                tag = "good" if r[2] == "жив" else "bad"
                tree.insert("", "end", values=r, tags=(tag,))

    def _fill_domain_table(self, routes):
        tree = self.tree_dom
        cur = {tree.item(i, "values")[0]: i for i in tree.get_children()}
        for d, s in list(routes.items())[:200]:
            ms = "—" if s.get("ms") is None else "%d" % s["ms"]
            vals = [d, s.get("route", "—"), ms, "%d с" % (s.get("age_sec") or 0)]
            route = s.get("route", "")
            tag = ("good" if route in ("напрямую", "direct") else
                   "bad" if "недоступен" in route or route == "—" else "acc")
            if d in cur:
                tree.item(cur[d], values=vals, tags=(tag,))
            else:
                tree.insert("", "end", values=vals, tags=(tag,))

    def _forget_route(self):
        sel = self.tree_dom.selection()
        if not sel:
            return
        domain = self.tree_dom.item(sel[0], "values")[0]
        if self.engine.running:
            self.engine.loop.call_soon_threadsafe(lambda: self.engine.cache.drop(domain))
            self.tree_dom.delete(sel[0])
            self.log("Забыт маршрут: %s" % domain)

    # ---------------- действия: прокси ----------------
    def _add_proxy(self):
        t = self.e_proxy_type.get()
        host = self.e_proxy_host.get().strip()
        port = self.e_proxy_port.get().strip()
        user = self._entry_value(self.e_proxy_user)
        pwd = self._entry_value(self.e_proxy_pass)
        if not host or not port.isdigit():
            messagebox.showwarning("HaswellProxy", "Укажите хост и порт прокси.")
            return
        spec = {"type": t, "host": host, "port": int(port)}
        if user:
            spec["username"] = user
            spec["password"] = pwd
        self.cfg.setdefault("proxies", []).append(spec)
        self._save_cfg()

        def done(okflag, obj=None):
            if okflag:
                self.ui(lambda: self.log("Прокси добавлен: %s" % obj.label))
                self.after(200, self._test_all)
            else:
                self.ui(lambda: messagebox.showerror("HaswellProxy", str(obj)))

        self.engine.add_proxy(spec, done)
        self.e_proxy_host.delete(0, "end")
        self.e_proxy_port.delete(0, "end")

    def _remove_proxy(self):
        sel = self.tree_prox.selection()
        if not sel:
            return
        label = self.tree_prox.item(sel[0], "values")[0]
        self.tree_prox.delete(sel[0])
        if label.startswith("◆ "):
            messagebox.showinfo("HaswellProxy", "Серверы Amnezia убираются на вкладке «Amnezia VPN».")
            return
        self.cfg["proxies"] = [p for p in self.cfg.get("proxies", [])
                               if not (p.get("host") in label and str(p.get("port")) in label)]
        self._save_cfg()
        self.engine.remove_proxy(label, lambda: None)
        self.log("Прокси удалён: %s" % label)

    def _test_all(self):
        def done():
            self.ui(lambda: self.log("Проверка прокси завершена."))
        self.engine.test_proxies(done)
        self.log("Проверяю прокси…")

    def _test_selected_proxy(self, _evt=None):
        sel = self.tree_prox.selection()
        if not sel:
            return
        label = self.tree_prox.item(sel[0], "values")[0]
        if self.engine.running:
            for p in self.engine.proxies + self.engine.servers:
                if p.label in label:
                    def cb(ok, info):
                        msg = ("%s: %.0f мс" % (label, info)) if ok else ("%s: %s" % (label, info))
                        self.ui(lambda: self.log(msg))
                    self.engine.test_one(p, cb)
                    break

    # ---------------- действия: диагностика ----------------
    def _diag_dialog(self):
        dlg = tk.Toplevel(self)
        dlg.title("Диагностика домена")
        dlg.configure(bg=C.bg1)
        dlg.geometry("560x470")
        dlg.transient(self)

        tk.Label(dlg, text="Домен для проверки:", bg=C.bg1, fg=C.tx0,
                 font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=16, pady=(16, 4))
        ent = ttk.Entry(dlg, width=44)
        ent.pack(anchor="w", padx=16)
        ent.insert(0, "www.youtube.com")
        res = tk.Text(dlg, bg=C.bg0, fg=C.tx1, bd=0, highlightthickness=1,
                      highlightbackground=C.line, font=("Consolas", 9), height=16)
        res.pack(fill="both", expand=True, padx=16, pady=12)

        def run():
            host = ent.get().strip()
            res.delete("1.0", "end")
            res.insert("end", "Проверяю %s …\n\n" % host)
            if not self.engine.running:
                res.insert("end", "Движок остановлен — запустите его кнопкой вверху.\n")
                return

            def done(h, items):
                def show():
                    res.delete("1.0", "end")
                    if not items:
                        res.insert("end", "Нет кандидатов (нет прокси и обход DPI выключен?).")
                        return
                    for it in items:
                        if it["ok"]:
                            res.insert("end", "✔ %-8s %-18s %6.0f мс\n"
                                       % (it["kind"], it["label"], it["ms"]))
                        else:
                            res.insert("end", "✘ %-8s %-18s %s\n"
                                       % (it["kind"], it["label"], it.get("reason", "")))
                    ok_items = [i for i in items if i["ok"]]
                    if ok_items:
                        best = min(ok_items, key=lambda i: i["ms"])
                        res.insert("end", "\nПобедил бы: %s (%s), %.0f мс"
                                   % (best["kind"], best["label"], best["ms"]))
                self.ui(show)

            self.engine.diag(host, done)

        bar = tk.Frame(dlg, bg=C.bg1)
        bar.pack(fill="x", padx=16, pady=(0, 14))
        ttk.Button(bar, text="Проверить", style="Accent.TButton", command=run).pack(side="left")
        ttk.Button(bar, text="Закрыть", command=dlg.destroy).pack(side="right")

    # ---------------- действия: PAC/админка ----------------
    def _pac_url(self):
        mode = self.cfg.get("pac_mode", "smart")
        suffix = "all.pac" if mode == "all" else "haswell.pac"
        return "http://127.0.0.1:%d/pac/%s" % (self.cfg["admin_port"], suffix)

    def _copy_pac(self):
        url = self._pac_url()
        self.clipboard_clear()
        self.clipboard_append(url)
        self.log("PAC-адрес скопирован: %s" % url)

    def _open_admin(self):
        import webbrowser
        webbrowser.open("http://127.0.0.1:%d/status" % self.cfg["admin_port"])
        self.log("Открыта админка в браузере.")

    def _regen_pac(self):
        self.log("PAC пересобирается автоматически из списка доменов (файл %s)." % self._pac_url())

    # ---------------- действия: настройки ----------------
    def _apply_mode(self):
        self.cfg["mode"] = self.var_mode.get()
        self.engine.cfg["mode"] = self.cfg["mode"]
        self.log("Режим: %s" % self.cfg["mode"])

    def _apply_dpi(self):
        self.cfg["dpi_engine"] = bool(self.var_dpi.get())
        self.engine.cfg["dpi_engine"] = self.cfg["dpi_engine"]
        self._update_status_badges()
        self.log("Обход DPI: %s" % ("вкл" if self.cfg["dpi_engine"] else "выкл"))

    def _apply_pac(self):
        self.cfg["pac_mode"] = self.var_pac.get()
        self.log("PAC: %s" % self._pac_url())

    def _save_settings(self):
        for key, var in self.adv_vars.items():
            try:
                val = float(var.get())
                self.cfg[key] = int(val) if float(val).is_integer() else val
            except Exception:
                pass
        self.cfg["dpi_strategies"] = [s for s, v in self.strategy_vars.items() if v.get()]
        self.engine.cfg.update({k: self.cfg[k] for k in
                                ("slow_direct_ms", "attempt_timeout_sec", "tournament_budget_sec",
                                 "split_delay_ms", "route_ttl_sec", "dpi_strategies")})
        self._save_cfg()
        self.log("Настройки сохранены.")

    def _reset_settings(self):
        for key, var in self.adv_vars.items():
            var.set(float(ENGINE.DEFAULT_CONFIG.get(key, 0)))
        for s, v in self.strategy_vars.items():
            v.set(True)
        self.log("Значения сброшены к рекомендуемым (нажмите «Сохранить»).")

    def _open_cfg(self):
        try:
            if sys.platform.startswith("win"):
                os.startfile(self.cfg_path)  # noqa
            elif sys.platform == "darwin":
                subprocess.Popen(["open", self.cfg_path])
            else:
                subprocess.Popen(["xdg-open", self.cfg_path])
        except Exception:
            self.log("Конфиг: %s" % self.cfg_path)

    def _save_cfg(self):
        self.cfg["pac_mode"] = self.cfg.get("pac_mode", "smart")
        try:
            with open(self.cfg_path, "w", encoding="utf-8") as f:
                json.dump(self.cfg, f, ensure_ascii=False, indent=2)
        except OSError as e:
            # например, exe в Program Files без прав: пишем в профиль пользователя
            fallback = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")),
                                    "HaswellProxy", "haswellproxy.json")
            try:
                os.makedirs(os.path.dirname(fallback), exist_ok=True)
                with open(fallback, "w", encoding="utf-8") as f:
                    json.dump(self.cfg, f, ensure_ascii=False, indent=2)
                self.cfg_path = fallback
                self.log("Настройки сохранены в %s" % fallback)
            except OSError:
                self.log("Не удалось сохранить настройки: %s" % e)

    # ---------------- действия: Amnezia ----------------
    def _import_amnezia(self):
        path = filedialog.askopenfilename(
            title="Конфиг AmneziaVPN",
            filetypes=[("Конфиги Amnezia", "*.vpn *.conf *.json *.txt"), ("Все файлы", "*.*")])
        if not path:
            return
        try:
            conf = parse_amnezia_conf(path)
            servers = amnezia_servers_from_conf(conf)
        except Exception as e:
            messagebox.showerror("HaswellProxy", "Не удалось разобрать конфиг:\n%s" % e)
            return
        if not servers:
            messagebox.showwarning("HaswellProxy",
                                   "Файл прочитан, но серверов не нашлось.\n"
                                   "Пришлите этот конфиг — скажу, как поддержать его формат.")
            return
        self.cfg.setdefault("amnezia_servers", [])
        known = {(s.get("host"), s.get("port")) for s in self.cfg["amnezia_servers"]}
        added = 0
        for s in servers:
            if (s["host"], s["port"]) not in known:
                s["enabled"] = True
                s["socks_port"] = s.get("socks_port", 1080)
                self.cfg["amnezia_servers"].append(s)
                added += 1
        self._save_cfg()
        self._reload_amnezia_into_engine()
        self._fill_amnezia_table()
        self.amn_status.configure(
            text="Импортировано серверов: %d (всего %d). Нажмите «Пинг всех серверов»."
                 % (added, len(self.cfg["amnezia_servers"])))
        self.log("Amnezia: импортировано %d серверов из %s" % (added, os.path.basename(path)))
        self._ping_amnezia_all()

    def _reload_amnezia_into_engine(self):
        if not self.engine.running:
            return
        def reload():
            self.engine.servers = []
            for i, spec in enumerate(self.cfg.get("amnezia_servers") or []):
                try:
                    srv = ENGINE.Proxy({"type": "socks5", "host": spec.get("host", ""),
                                        "port": int(spec.get("socks_port", 1080)),
                                        "label": spec.get("label") or spec.get("host", "")}, i)
                    srv.proto = spec.get("proto")
                    srv.enabled = spec.get("enabled", True)
                    self.engine.servers.append(srv)
                except Exception:
                    pass
            self.engine.dispatcher.proxies = self.engine.proxies + self.engine.servers
        self.engine.loop.call_soon_threadsafe(reload)

    def _fill_amnezia_table(self):
        self.tree_amn.delete(*self.tree_amn.get_children())
        servers = self.cfg.get("amnezia_servers") or []
        for s in servers:
            self.tree_amn.insert("", "end", values=self._amn_row(s))
        # запускаем определение страны в фоне, если ещё не сделано
        missing = [s for s in servers if not s.get("geo") and s.get("host")]
        if missing and GEO:
            self.log("Amnezia: определяю страны для %d серверов…" % len(missing))
            threading.Thread(target=self._geolocate_servers, args=(missing,), daemon=True).start()

    def _amn_row(self, s):
        """Одна строка таблицы: сервер | протокол | страна | пинг | статус."""
        geo = s.get("geo") or {}
        code = geo.get("code") or ""
        country = geo.get("country") or ""
        if country:
            country_txt = country
            if geo.get("city"):
                country_txt += ", " + geo["city"]
        else:
            country_txt = "определяю…" if s.get("host") else "—"
        ping = s.get("ping_ms")
        ping_txt = "—" if ping is None else "%.0f" % ping
        proto = s.get("proto") or "—"
        if proto == "?":
            proto = "авто"
        return (s.get("label") or s.get("host") or "?",
                proto, country_txt, ping_txt, s.get("state") or "")

    def _geolocate_servers(self, servers):
        """Определяет страну по IP для серверов Amnezia (без блокировки интерфейса)."""
        try:
            geos = GEO.lookup_many([s.get("host") for s in servers if s.get("host")])
        except Exception:
            return

        def apply():
            for s in servers:
                g = geos.get(s.get("host"))
                if g:
                    s["geo"] = g
            self._save_cfg()
            self._fill_amnezia_table_norecurse()
            for s in servers:
                g = s.get("geo") or {}
                if g.get("country"):
                    self.log("Amnezia: %s → %s" % (s.get("host"), g.get("country")))
        self.ui(apply)

    def _fill_amnezia_table_norecurse(self):
        """Заполнение без повторного запуска геолокации (чтобы не зациклиться)."""
        self.tree_amn.delete(*self.tree_amn.get_children())
        for s in self.cfg.get("amnezia_servers") or []:
            self.tree_amn.insert("", "end", values=self._amn_row(s))

    def _ping_amnezia_all(self):
        servers = self.cfg.get("amnezia_servers") or []
        if not servers:
            messagebox.showinfo("HaswellProxy",
                                "Сначала добавьте сервер: «+ Добавить сервер» или «Автоимпорт конфигов».")
            return
        # перерисовываем с колонкой «проверяю…»
        self.tree_amn.delete(*self.tree_amn.get_children())
        for s in servers:
            row = list(self._amn_row(s))
            row[4] = "проверяю…"
            self.tree_amn.insert("", "end", values=tuple(row))
        self.amn_status.configure(text="Опрашиваю %d серверов…" % len(servers))

        def worker():
            results = []
            for s in servers:
                host = s.get("host") or ""
                port = int(s.get("port") or 443)
                if not host:
                    results.append((s, None, "нет адреса"))
                    continue
                # сначала DNS — чтобы объяснить причину точно
                ms, err = tcp_ping(host, port, timeout=2.5)
                results.append((s, ms, err))

            def apply():
                best = None
                for s, ms, err in results:
                    s["ping_ms"] = ms
                    if ms is not None and (best is None or ms < best[1]):
                        best = (s, ms)
                self._save_cfg()
                self._fill_amnezia_table()
                for s, ms, err in results:
                    if err:
                        if err == "DNS":
                            s["state"] = "не найден (DNS): проверьте адрес"
                        elif err == "таймаут":
                            s["state"] = ("порт %s закрыт или сервер молчит"
                                          % (s.get("port") or 443))
                        else:
                            s["state"] = "недоступен: " + err
                    elif best and s is best[0]:
                        s["state"] = "★ быстрейший — выбирайте его"
                    elif ms is not None and ms < 150:
                        s["state"] = "быстрый"
                    elif ms is not None and ms < 400:
                        s["state"] = "норма"
                    else:
                        s["state"] = "медленный"
                self._save_cfg()
                self._fill_amnezia_table_norecurse()
                if best:
                    self.amn_status.configure(
                        text="Готово. Быстрейший сервер: %s — %.0f мс." % (best[0]["host"], best[1]))
                    self.log("Amnezia: лучший сервер %s — %.0f мс" % (best[0]["host"], best[1]))
                else:
                    bad = [s for s, ms, err in results if err]
                    tip = ""
                    if bad:
                        first = bad[0]
                        tip = (" Первый не ответил: %s. Если сервер жив, укажите "
                               "правильный порт (для AmneziaWG — 51820/udp, для XRay — 443)."
                               % first.get("host"))
                    self.amn_status.configure(
                        text="Ни один сервер не ответил по TCP." + tip)
                    self.log("Amnezia: ни один сервер не ответил по TCP")

            self.ui(apply)

        threading.Thread(target=worker, daemon=True).start()

    def _add_amnezia_manual(self):
        """Диалог: добавить сервер Amnezia вручную по IP / ключу."""
        win = tk.Toplevel(self)
        win.title("Добавить сервер Amnezia")
        win.configure(bg=C.bg0)
        win.geometry("640x420")
        win.transient(self)

        tk.Label(win, text="Адрес сервера Amnezia", bg=C.bg0, fg=C.tx0,
                 font=("Segoe UI", 13, "bold"), anchor="w").pack(fill="x", padx=18, pady=(16, 2))
        tk.Label(win, text="Вставьте IP, IP:порт или ключ. Порт по умолчанию — 443 (XRay) / 51820 (AmneziaWG).",
                 bg=C.bg0, fg=C.tx2, font=("Segoe UI", 9), anchor="w",
                 wraplength=600, justify="left").pack(fill="x", padx=18)

        var = tk.StringVar()
        ent = ttk.Entry(win, textvariable=var, font=("Consolas", 11))
        ent.pack(fill="x", padx=18, pady=(12, 6))
        ent.focus_set()

        hint = tk.Label(win, text="Примеры: 37.235.244.229 · 37.235.244.229:51820 · "
                                  "37.235.244.229:51820:awg · awg 37.235.244.229 · vpn://…",
                        bg=C.bg0, fg=C.tx2, font=("Segoe UI", 8), anchor="w",
                        wraplength=600, justify="left")
        hint.pack(fill="x", padx=18)

        lbl_err = tk.Label(win, text="", bg=C.bg0, fg=C.bad, font=("Segoe UI", 9),
                           anchor="w", wraplength=600, justify="left")
        lbl_err.pack(fill="x", padx=18, pady=(8, 0))

        btns = tk.Frame(win, bg=C.bg0)
        btns.pack(fill="x", padx=18, pady=(12, 16), side="bottom")

        def do_add():
            if not ALOOKUP:
                lbl_err.configure(text="Модуль amnezia_lookup.py не найден — распакуйте архив заново.")
                return
            try:
                srv = ALOOKUP.parse_server_input(var.get())
            except ValueError as e:
                lbl_err.configure(text="Не понял адрес: %s" % e)
                return
            self.cfg.setdefault("amnezia_servers", [])
            known = {(x.get("host"), x.get("port")) for x in self.cfg["amnezia_servers"]}
            if (srv["host"], srv["port"]) in known:
                lbl_err.configure(text="Такой сервер уже есть в списке.")
                return
            self.cfg["amnezia_servers"].append(srv)
            self._save_cfg()
            self._reload_amnezia_into_engine()
            win.destroy()
            self.amn_status.configure(text="Добавлен сервер %s (порт %d). Пингую…"
                                      % (srv["host"], srv["port"]))
            self.log("Amnezia: вручную добавлен %s:%d" % (srv["host"], srv["port"]))
            self._fill_amnezia_table()
            self._ping_amnezia_all()

        ttk.Button(btns, text="Добавить и проверить", style="Accent.TButton",
                   command=do_add).pack(side="left")
        ttk.Button(btns, text="Отмена", command=win.destroy).pack(side="left", padx=8)
        ent.bind("<Return>", lambda e: do_add())

        win.update_idletasks()
        try:
            x = self.winfo_rootx() + (self.winfo_width() - 640) // 2
            y = self.winfo_rooty() + 80
            win.geometry("+%d+%d" % (max(0, x), max(0, y)))
        except Exception:
            pass

    def _remove_amnezia(self):
        sel = self.tree_amn.selection()
        if not sel:
            return
        idx = self.tree_amn.index(sel[0])
        servers = self.cfg.get("amnezia_servers") or []
        if not (0 <= idx < len(servers)):
            return
        gone = servers.pop(idx)
        self.cfg["amnezia_servers"] = servers
        self._save_cfg()
        self._reload_amnezia_into_engine()
        self._fill_amnezia_table_norecurse()
        self.log("Сервер Amnezia удалён: %s" % (gone.get("host")))
        self.amn_status.configure(text="Удалён %s. Осталось серверов: %d."
                                  % (gone.get("host"), len(servers)))

    def _amnezia_help(self):
        messagebox.showinfo(
            "Как импортировать серверы Amnezia",
            "В приложении AmneziaVPN: выберите сервер → «Поделиться» → «Скопировать конфиг» "
            "или экспортируйте файл .vpn, сохраните и укажите его здесь.\n\n"
            "Что умеет HaswellProxy после импорта:\n"
            "  • пинг до каждого сервера и подсказка, какой выбрать;\n"
            "  • запуск AmneziaVPN прямо из этого окна;\n"
            "  • если у сервера есть SOCKS-порт — прокси-фолбэк через лучший сервер.")

    def _launch_amnezia(self):
        candidates = [
            r"C:\Program Files\AmneziaVPN\AmneziaVPN.exe",
            r"C:\Program Files (x86)\AmneziaVPN\AmneziaVPN.exe",
            os.path.expandvars(r"%LOCALAPPDATA%\Programs\AmneziaVPN\AmneziaVPN.exe"),
            "/Applications/AmneziaVPN.app",
        ]
        for c in candidates:
            if c and os.path.exists(c):
                try:
                    if c.endswith(".app"):
                        subprocess.Popen(["open", c])
                    else:
                        subprocess.Popen([c])
                    self.log("AmneziaVPN запущен: %s" % c)
                    return
                except Exception as e:
                    self.log("Не удалось запустить Amnezia: %s" % e)
        messagebox.showinfo("HaswellProxy",
                            "AmneziaVPN не найден в стандартных местах.\n"
                            "Запустите его вручную — проксиhop продолжит работать рядом.")

    # ---------------- журнал ----------------
    def _log_hook(self):
        # перенаправляем лог движка (ENGINE.log) в окно
        app = self

        def gui_log(msg):
            app.after(0, lambda: app.log(str(msg)))
        ENGINE.log = gui_log
        self.after(3000, self._log_hook)

    def ui(self, fn):
        """Безопасно выполнить функцию в главном потоке Tk из любого потока."""
        try:
            self._ui_queue.put(fn)
        except Exception:
            pass

    def _ui_poll(self):
        """Дренаж очереди из фоновых потоков (вызывается только в главном потоке)."""
        for _ in range(200):
            try:
                fn = self._ui_queue.get_nowait()
            except Exception:
                break
            try:
                fn()
            except Exception as e:
                try:
                    self.log("UI-callback: %s" % e)
                except Exception:
                    pass
        try:
            self.after(100, self._ui_poll)
        except Exception:
            pass

    def log(self, msg):
        line = time.strftime("[%H:%M:%S] ") + str(msg)
        self.log_lines.append(line)
        if len(self.log_lines) > 800:
            self.log_lines = self.log_lines[-800:]
        try:
            self.txt_log.configure(state="normal")
            self.txt_log.insert("end", line + "\n")
            self.txt_log.see("end")
            self.txt_log.configure(state="disabled")
        except Exception:
            pass


# ============================================================================
# main
# ============================================================================

def main():
    try:
        app = App()
        app.mainloop()
    except Exception:
        traceback.print_exc()
        try:
            import tkinter.messagebox as mb
            mb.showerror("HaswellProxy", "Ошибка запуска интерфейса:\n" + traceback.format_exc()[-1500:])
        except Exception:
            pass


if __name__ == "__main__":
    main()
