#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
amnezia_finder.py — автоматический поиск и разбор конфигов AmneziaVPN.

Зачем: чтобы не искать вручную файлы и не выяснять, в каком они формате.
Модуль обходит типичные места, где лежат конфиги, и вытаскивает список серверов.

Что ищет:
  • ~/Downloads, ~/Desktop, ~/Documents, ~ (файлы *.vpn, *.ovpn, *.conf, *.json)
  • Windows: %APPDATA%\\AmneziaVPN, %LOCALAPPDATA%\\AmneziaVPN, %USERPROFILE%\\AppData
  • Linux: ~/.config/AmneziaVPN, ~/.local/share/AmneziaVPN
  • macOS: ~/Library/Application Support/AmneziaVPN

Форматы:
  • файл .vpn с содержимым vpn://...
  • JSON-экспорт Amnezia (containers / servers)
  • .conf с текстом vpn:// внутри
  • обычные WireGuard/OVPN конфиги (ищем Endpoint / remote — хотя бы один сервер)
"""

import base64
import glob
import json
import os
import sys
import zlib

HOME = os.path.expanduser("~")

CONFIG_EXTS = (".vpn", ".ovpn", ".conf", ".json", ".txt")


# ============================================================================
# Разбор
# ============================================================================

def _b64_pad(s):
    s = s.strip().replace("\n", "").replace("\r", "")
    if s.startswith("vpn://"):
        s = s[6:]
    s = s.replace("-", "+").replace("_", "/")
    return s + "=" * (-len(s) % 4)


def decode_amnezia_uri(text):
    raw = base64.b64decode(_b64_pad(text))
    for attempt in ("zlib", "gzip", "raw"):
        try:
            if attempt == "zlib":
                data = zlib.decompress(raw)
            elif attempt == "gzip":
                data = zlib.decompress(raw, 16 + zlib.MAX_WBITS)
            else:
                data = raw
            obj = json.loads(data.decode("utf-8", "replace"))
            if isinstance(obj, dict):
                return obj
        except Exception:
            continue
    raise ValueError("не удалось разобрать vpn:// (возможно, формат новее)")


AWG_KEYS = frozenset((
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
    "i1", "i2", "i3", "i4", "i5", "headerprotectionkey", "contentpaddingaddition",
    "rekeyaftertime", "rekeytimeout", "rejectaftertime", "keepalivetimeout",
    "maxhandshakeattempts",
))


def split_endpoint(value):
    """
    «1.2.3.4:5375» → (host, port), «[2a01::1]:5375» → (host, port),
    «vpn.example.com:51820» → (host, port), «vpn.example.com» → (host, None).
    """
    value = (value or "").strip().strip('"').strip("'")
    if value.startswith("["):
        end = value.find("]")
        if end > 0:
            host = value[1:end]
            rest = value[end + 1:].lstrip(":")
            return host, int(rest) if rest.isdigit() else None
    if value.count(":") == 1:
        host, _, port = value.partition(":")
        if port.isdigit():
            return host.strip(), int(port)
    return value, None


def awg_summary(text):
    """
    Человеческая сводка параметров AmneziaWG: «Jc=5, S1=29, S2=610, S3=713,
    S4=12, H1–H4, I1–I5». Нужна, чтобы видеть: конфиг прочитан целиком,
    включая поля новых версий (S3/S4, I1…I5, HeaderProtectionKey).
    """
    vals = {}
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        if key.lower() in AWG_KEYS:
            vals[key] = val.strip()
    if not vals:
        return ""
    parts = []
    for name in ("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4"):
        if name in vals:
            parts.append("%s=%s" % (name, vals[name]))
    hs = [n for n in ("H1", "H2", "H3", "H4") if n in vals]
    if hs:
        parts.append("H1–H4" if len(hs) == 4 else ",".join(hs))
    ins = [n for n in ("I1", "I2", "I3", "I4", "I5") if n in vals]
    if ins:
        parts.append("I1–I5" if len(ins) == 5 else ",".join(ins))
    if "HeaderProtectionKey" in vals:
        parts.append("HeaderProtectionKey")
    if "ContentPaddingAddition" in vals:
        parts.append("ContentPadding")
    return "AmneziaWG: " + ", ".join(parts)


def parse_wg_conf(text):
    """
    Текст WireGuard/AmneziaWG .conf → {"servers": [...], "proto": ...} или None.

    Важно: берём настоящий порт из «Endpoint = host:5375», а протокол определяем
    по параметрам обфускации AmneziaWG (Jc, S1…S4, H1…H4, I1…I5 и т. д.).
    """
    endpoint, awg = None, False
    dns = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or "=" not in line:
            continue
        key, _, val = line.partition("=")
        low = key.strip().lower()
        val = val.strip()
        if low == "endpoint":
            endpoint = val
        elif low in AWG_KEYS:
            awg = True
        elif low == "dns":
            dns = val
    if not endpoint:
        return None
    host, port = split_endpoint(endpoint)
    if not host:
        return None
    proto = "amneziawg" if awg else "wireguard"
    extra = {"awg": awg_summary(text)} if awg else {}
    return {"servers": [{"host": host, "port": port or 51820, "proto": proto,
                         "label": "%s · %s" % (host, proto)}],
            "proto": proto, "dns": dns, "endpoint": endpoint, **extra}


def parse_amnezia_conf(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read().strip()
    if not text:
        raise ValueError("пустой файл")
    if text.startswith("{"):
        return json.loads(text)
    if "vpn://" in text:
        return decode_amnezia_uri(text[text.index("vpn://"):].split()[0].strip())
    # WireGuard / AmneziaWG: настоящий Endpoint с портом и протоколом
    wg = parse_wg_conf(text)
    if wg:
        return wg
    # OpenVPN: ищем remote
    for line in text.splitlines():
        line = line.strip()
        if line.lower().startswith("remote "):
            parts = line.split()
            if len(parts) >= 2:
                port = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 443
                return {"servers": [{"host": parts[1], "port": port, "protocol": "openvpn"}]}
    raise ValueError("не похоже на конфиг Amnezia/WireGuard/OpenVPN")


def _proto_of(c):
    c = (c or "").lower()
    for key, val in (("amneziawg", "amneziawg"), ("wireguard", "wireguard"), ("openvpn", "openvpn"),
                     ("xray", "xray"), ("vless", "xray"), ("vmess", "xray"), ("reality", "xray"),
                     ("cloak", "cloak"), ("shadowsocks", "shadowsocks"), ("mtproto", "mtproto")):
        if key in c:
            return val
    return c or "?"


def _port_of(cont):
    for key in ("port", "server_port", "Port"):
        if key in cont and str(cont[key]).isdigit():
            return int(cont[key])
    for inner_key in ("awg", "wireguard", "openvpn"):
        inner = cont.get(inner_key)
        if isinstance(inner, dict):
            for key in ("port", "server_port", "Port"):
                if key in inner and str(inner[key]).isdigit():
                    return int(inner[key])
    if "openvpn" in " ".join(str(k) for k in cont.keys()):
        return 443
    return 443


def amnezia_servers_from_conf(conf):
    out = []
    for src in (conf.get("containers") or []):
        host = (src.get("hostName") or "").strip()
        if not host:
            continue
        out.append({"host": host, "port": _port_of(src), "proto": _proto_of(src.get("container")),
                    "label": "%s · %s" % (host, _proto_of(src.get("container")))})
    if not out:
        for src in (conf.get("servers") or []):
            host = (src.get("hostName") or src.get("host") or "").strip()
            if not host:
                continue
            try:
                port = int(src.get("port") or 443)
            except Exception:
                port = 443
            proto = _proto_of(src.get("protocol") or src.get("proto") or "")
            if proto == "?" and src.get("proto"):
                proto = src["proto"]
            out.append({"host": host, "port": port, "proto": proto,
                        "label": "%s · %s" % (host, proto)})
    return out


# ============================================================================
# Автопоиск
# ============================================================================

def candidate_dirs():
    dirs = [
        os.path.join(HOME, "Downloads"),
        os.path.join(HOME, "Desktop"),
        os.path.join(HOME, "Documents"),
        HOME,
        os.path.join(HOME, ".config", "AmneziaVPN"),
        os.path.join(HOME, ".local", "share", "AmneziaVPN"),
        os.path.join(HOME, "Library", "Application Support", "AmneziaVPN"),
    ]
    for env in ("APPDATA", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if base:
            dirs.append(os.path.join(base, "AmneziaVPN"))
    if sys.platform.startswith("win"):
        dirs.append(os.path.join(HOME, "AppData", "Roaming", "AmneziaVPN"))
    seen, out = set(), []
    for d in dirs:
        if d and os.path.isdir(d) and d not in seen:
            seen.add(d)
            out.append(d)
    return out


def find_config_files(max_per_dir=300, max_age_days=None):
    """Возвращает список путей, похожих на конфиги Amnezia/WireGuard/OpenVPN."""
    found = []
    for d in candidate_dirs():
        try:
            entries = sorted(glob.glob(os.path.join(d, "*")), key=os.path.getmtime, reverse=True)
        except Exception:
            continue
        count = 0
        for path in entries:
            if count >= max_per_dir:
                break
            if not os.path.isfile(path):
                continue
            low = path.lower()
            if not low.endswith(CONFIG_EXTS):
                continue
            base = os.path.basename(low)
            # интересуют либо расширения Amnezia, либо имена с amnezia/vpn
            if (low.endswith((".vpn", ".ovpn", ".conf"))
                    or "amnezia" in base or base.startswith("vpn")):
                found.append(path)
                count += 1
    # уникальные
    seen, out = set(), []
    for p in found:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def collect_auto(max_files=40):
    """
    Полный автопоиск: находит файлы, разбирает, объединяет серверы.
    Возвращает (servers, report) где report — список (файл, результат/ошибка).
    """
    servers, report, seen = [], [], set()
    for path in find_config_files()[:max_files]:
        try:
            conf = parse_amnezia_conf(path)
            got = amnezia_servers_from_conf(conf)
        except Exception as e:
            report.append((path, "пропущен: %s" % str(e)[:80]))
            continue
        if not got:
            report.append((path, "файл прочитан, серверов не найдено"))
            continue
        added = 0
        for s in got:
            key = (s["host"], s["port"])
            if key in seen:
                continue
            seen.add(key)
            s.setdefault("socks_port", 1080)
            s["enabled"] = True
            s.setdefault("label", "%s · %s" % (s["host"], s.get("proto", "?")))
            servers.append(s)
            added += 1
        report.append((path, "найдено серверов: %d%s" % (len(got), "" if added else " (все уже были)")))
    return servers, report


# ============================================================================
# Проверка модуля без Amnezia
# ============================================================================

if __name__ == "__main__":
    print("Ищу конфиги Amnezia в типичных местах…")
    files = find_config_files()
    if not files:
        print("  ничего не найдено. Это нормально, если Amnezia ещё не экспортировала конфиг.")
        print("  Проверенные папки:")
        for d in candidate_dirs():
            print("    -", d)
    else:
        print("  найдено файлов:", len(files))
        for f in files:
            print("   ", f)
    servers, report = collect_auto()
    print("\nСерверов собрано:", len(servers))
    for s in servers:
        print("   %-40s %s:%s" % (s.get("label"), s["host"], s["port"]))
