#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
relay_proxy.py — «Общий прокси» для телефонов и других устройств.

Задача: телефон (WhatsApp/Telegram или вся система) подключается к HaswellProxy,
а HaswellProxy отправляет трафик дальше — через сервер из вашего конфига Amnezia
(или через любой ваш SOCKS5). Получается цепочка:

    телефон → HaswellProxy (этот компьютер) → сервер Amnezia → интернет

Два входа:
  1. SOCKS5 без пароля на 0.0.0.0:10808 — для Telegram («Прокси → SOCKS5»).
  2. HTTP CONNECT прокси на 0.0.0.0:10809 — для WhatsApp («Прокси → вручную»)
     и для системных настроек прокси на телефоне.

Выходы (выбираются автоматически по живучести и пингу):
  • серверы из вкладки Amnezia (если у них указан SOCKS-порт на сервере);
  • пул прокси из вкладки «Прокси»;
  • если ничего не задано — прямое подключение (телефон ходит через ваш IP).

Все настройки — в haswellproxy.json, раздел "relay".
"""

import asyncio
import base64
import ipaddress
import json
import os
import socket
import statistics
import struct
import time

VERSION = "1.0"


# ============================================================================
# Аутентификация и адреса
# ============================================================================

def _allowed_networks(networks):
    result = []
    for net in networks or []:
        try:
            result.append(ipaddress.ip_network(net, strict=False))
        except Exception:
            continue
    return result


def is_allowed(peer_ip, allowed):
    if not allowed:
        return True
    try:
        ip = ipaddress.ip_address(peer_ip)
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    for net in allowed:
        if ip in net:
            return True
    return False


def get_lan_ip():
    """Локальный IP этого компьютера в домашней сети (для инструкции на телефоне)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


# ============================================================================
# Выходы: список «куда отправлять трафик телефона»
# ============================================================================

class Upstream:
    """Один выход: прямое соединение или SOCKS5/HTTP прокси."""

    def __init__(self, spec, label=None):
        self.spec = spec or {}
        self.type = (self.spec.get("type") or "direct").lower()
        self.host = self.spec.get("host", "")
        self.port = int(self.spec.get("port") or 0)
        self.username = self.spec.get("username", "") or ""
        self.password = self.spec.get("password", "") or ""
        self.label = label or ("напрямую" if self.type == "direct"
                               else "%s:%s" % (self.host, self.port))
        self.pings = []
        self.ok = True if self.type == "direct" else False
        self.fails = 0
        self.last_err = ""

    def note_ok(self, ms):
        self.pings.append(ms)
        if len(self.pings) > 6:
            self.pings.pop(0)
        self.ok = True
        self.fails = 0
        self.last_err = ""

    def note_fail(self, err):
        self.fails += 1
        self.last_err = str(err)[:120]
        if self.fails >= 2 and self.type != "direct":
            self.ok = False

    def score(self):
        if self.type == "direct":
            return 10 ** 6          # прямое — последний вариант
        if self.type == "tunnel":
            return 10 ** 5          # туннель ПК: ниже SOCKS, но выше «напрямую»
        if not self.pings:
            return 10 ** 7
        return statistics.median(self.pings) * (1 + self.fails)


def build_upstreams(cfg):
    """
    Выходы общего прокси. ЖЁСТКОЕ ПРАВИЛО: только серверы Amnezia с SOCKS-портом.
    Если их нет — возвращаем пустой список, и сервер откажется запускаться.
    Прямое соединение НЕ используется никогда (иначе трафик телефона
    пойдёт через ваш домашний IP — именно то, чего вы избегаете).
    """
    outs = []
    relay = (cfg.get("relay") or {})

    # 1) явно заданные в relay.upstreams
    for item in relay.get("upstreams") or []:
        try:
            u = Upstream(item)
            if u.type != "direct":          # прямое запрещено
                outs.append(u)
        except Exception:
            continue

    # 2) системный туннель Amnezia на этом ПК (opt-in, только если проверен)
    if relay.get("system_tunnel"):
        outs.append(Upstream({"type": "tunnel"},
                             label="Amnezia: туннель этого ПК"))

    # 3) серверы Amnezia с указанным socks_port
    for srv in cfg.get("amnezia_servers") or []:
        host = srv.get("host")
        sport = srv.get("socks_port")
        proto = (srv.get("proto") or "").lower()
        # AmneziaWG/WireGuard — это туннель, а не SOCKS: порт у них считается
        # настоящим только если его явно указал человек (socks_user_set).
        if proto in ("amneziawg", "wireguard") and not srv.get("socks_user_set"):
            continue
        if host and sport and srv.get("use_in_relay", True):
            outs.append(Upstream({
                "type": "socks5", "host": host, "port": int(sport),
                "username": srv.get("socks_user", ""),
                "password": srv.get("socks_pass", ""),
            }, label="Amnezia: %s" % (srv.get("label") or host)))

    return outs


# ============================================================================
# Тест выходов
# ============================================================================

async def probe_upstream(up, timeout=4.0):
    """Проверка выхода: CONNECT до gstatic через этот выход."""
    host, port = "www.gstatic.com", 443
    t0 = time.perf_counter()
    try:
        if up.type in ("direct", "tunnel"):
            r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        else:
            r, w = await asyncio.wait_for(asyncio.open_connection(up.host, up.port), timeout)
            if up.type.startswith("socks"):
                await socks5_connect(r, w, up, host, port)
            else:
                await http_connect(r, w, up, host, port)
        ms = (time.perf_counter() - t0) * 1000
        up.note_ok(ms)
        try:
            w.close()
        except Exception:
            pass
        return True, round(ms, 1)
    except Exception as e:
        up.note_fail(e)
        return False, str(e)[:80]


async def probe_all(ups):
    await asyncio.gather(*(probe_upstream(u) for u in ups))


# ============================================================================
# Подключение через выход
# ============================================================================

async def socks5_connect(reader, writer, up, host, port, timeout=10):
    if up.username:
        methods = b"\x00\x02"
    else:
        methods = b"\x00"
    writer.write(b"\x05" + bytes([len(methods)]) + methods)
    await writer.drain()
    rep = await asyncio.wait_for(reader.readexactly(2), timeout)
    if rep[1] == 0xFF:
        raise ConnectionError("SOCKS5: методы отклонены")
    if rep[1] == 0x02:
        u, p = up.username.encode(), up.password.encode()
        writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        await writer.drain()
        a = await asyncio.wait_for(reader.readexactly(2), timeout)
        if a[1] != 0:
            raise ConnectionError("SOCKS5: неверный логин/пароль")
    hb = host.encode("idna") if hasattr(host, "encode") else bytes(host)
    if len(hb) > 255:
        raise ConnectionError("SOCKS5: длинное имя")
    writer.write(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + int(port).to_bytes(2, "big"))
    await writer.drain()
    rep = await asyncio.wait_for(reader.readexactly(4), timeout)
    if rep[1] != 0:
        raise ConnectionError("SOCKS5: CONNECT отклонён (%d)" % rep[1])
    atyp = rep[3]
    if atyp == 1:
        await asyncio.wait_for(reader.readexactly(6), timeout)
    elif atyp == 3:
        ln = await asyncio.wait_for(reader.readexactly(1), timeout)
        await asyncio.wait_for(reader.readexactly(ln[0] + 2), timeout)
    elif atyp == 4:
        await asyncio.wait_for(reader.readexactly(18), timeout)


async def http_connect(reader, writer, up, host, port, timeout=10):
    extra = ""
    if up.username:
        cred = base64.b64encode(("%s:%s" % (up.username, up.password)).encode()).decode()
        extra = "\r\nProxy-Authorization: Basic " + cred
    writer.write(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d%s\r\n\r\n"
                  % (host, port, host, port, extra)).encode())
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
    status = head.split(b"\r\n", 1)[0]
    if b" 200" not in status:
        raise ConnectionError("HTTP-прокси: %s" % status.decode("latin-1", "replace"))


async def connect_via(up, host, port, timeout=10):
    if up.type == "direct":
        return await asyncio.wait_for(asyncio.open_connection(host, port, limit=65536), timeout)
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(up.host, up.port, limit=65536), timeout)
    try:
        if up.type.startswith("socks"):
            await socks5_connect(reader, writer, up, host, port, timeout)
        else:
            await http_connect(reader, writer, up, host, port, timeout)
        return reader, writer
    except Exception:
        try:
            writer.close()
        except Exception:
            pass
        raise


async def pick_and_connect(ups, host, port):
    """Пробует выходы по возрастанию счёта. Без выхода — исключение (никакого direct)."""
    if not ups:
        raise ConnectionError("Нет доступных выходов Amnezia. Добавьте сервер с SOCKS-портом.")
    last_err = None
    for up in sorted(ups, key=lambda u: u.score()):
        try:
            r, w = await connect_via(up, host, port)
            if up.type != "direct":
                up.note_ok(50)
            return up, r, w
        except Exception as e:
            up.note_fail(e)
            last_err = e
            continue
    raise ConnectionError("Все выходы Amnezia недоступны: %s" % str(last_err)[:120])


async def pipe(a_r, a_w, b_r, b_w):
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
    await asyncio.gather(pump(a_r, b_w), pump(b_r, a_w))


# ============================================================================
# SOCKS5-вход (для Telegram и системных настроек)
# ============================================================================

# ============================================================================
# UDP ASSOCIATE: DNS, QUIC и прочий UDP через тот же туннель
# ============================================================================

CMD_UDP_ASSOCIATE = 0x03

# Куда можно сходить DNS-запросом по TCP, если выход не умеет UDP.
# Телефон шлёт DNS по UDP, а мы переспрашиваем сервер по TCP — так работает всегда.
DNS_FALLBACK_PORTS = {53}


def _socks_addr(host, port):
    """Адрес в формате SOCKS5 (ATYP + адрес + порт)."""
    try:
        ip = ipaddress.ip_address(str(host))
        if ip.version == 4:
            return b"\x01" + ip.packed + int(port).to_bytes(2, "big")
        return b"\x04" + ip.packed + int(port).to_bytes(2, "big")
    except ValueError:
        hb = str(host).encode("idna")
        return b"\x03" + bytes([len(hb)]) + hb + int(port).to_bytes(2, "big")


def parse_udp_datagram(data):
    """Датаграмма SOCKS5: RSV(2) FRAG(1) ATYP(1) АДРЕС ПОРТ ДАННЫЕ."""
    if len(data) < 4:
        return None
    frag, atyp = data[2], data[3]
    i = 4
    if atyp == 0x01:
        if len(data) < 10:
            return None
        host, i = socket.inet_ntoa(data[4:8]), 8
    elif atyp == 0x04:
        if len(data) < 22:
            return None
        host, i = socket.inet_ntop(socket.AF_INET6, data[4:20]), 20
    elif atyp == 0x03:
        if len(data) < 5:
            return None
        ln = data[4]
        if len(data) < 7 + ln:
            return None
        host, i = data[5:5 + ln].decode("utf-8", "replace"), 5 + ln
    else:
        return None
    port = int.from_bytes(data[i:i + 2], "big")
    return host, port, frag, data[i + 2:]


def build_udp_datagram(host, port, payload):
    return b"\x00\x00\x00" + _socks_addr(host, port) + payload


async def read_socks_addr(reader, atyp, timeout=10):
    if atyp == 0x01:
        host = socket.inet_ntoa(await asyncio.wait_for(reader.readexactly(4), timeout))
    elif atyp == 0x04:
        raw = await asyncio.wait_for(reader.readexactly(16), timeout)
        host = socket.inet_ntop(socket.AF_INET6, raw)
    elif atyp == 0x03:
        ln = (await asyncio.wait_for(reader.readexactly(1), timeout))[0]
        host = (await asyncio.wait_for(reader.readexactly(ln), timeout)).decode("utf-8", "replace")
    else:
        raise ConnectionError("SOCKS5: неизвестный тип адреса")
    port = int.from_bytes(await asyncio.wait_for(reader.readexactly(2), timeout), "big")
    return host, port


async def socks5_greeting(reader, writer, up, timeout=10):
    """Приветствие и логин/пароль (если заданы) — общая часть для TCP и UDP."""
    methods = b"\x00\x02" if up.username else b"\x00"
    writer.write(b"\x05" + bytes([len(methods)]) + methods)
    await writer.drain()
    rep = await asyncio.wait_for(reader.readexactly(2), timeout)
    if rep[1] == 0xFF:
        raise ConnectionError("SOCKS5: методы отклонены")
    if rep[1] == 0x02:
        u, p = up.username.encode(), up.password.encode()
        writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        await writer.drain()
        a = await asyncio.wait_for(reader.readexactly(2), timeout)
        if a[1] != 0:
            raise ConnectionError("SOCKS5: неверный логин/пароль")


class UdpUpstream:
    """Одна UDP-сессия с выходом (сервером Amnezia) через SOCKS5 UDP ASSOCIATE."""

    def __init__(self, up, reader, writer, sock, on_data):
        self.up = up
        self.reader = reader
        self.writer = writer
        self.sock = sock
        self.on_data = on_data
        self.task = asyncio.ensure_future(self._recv_loop())
        self.sent = 0
        self.recv = 0

    @classmethod
    async def open(cls, up, on_data, timeout=6.0):
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(up.host, up.port), timeout)
        try:
            await socks5_greeting(reader, writer, up, timeout)
            writer.write(b"\x05\x03\x00" + _socks_addr("0.0.0.0", 0))
            await writer.drain()
            rep = await asyncio.wait_for(reader.readexactly(4), timeout)
            if rep[1] != 0:
                raise ConnectionError("UDP ASSOCIATE отклонён (%d)" % rep[1])
            bnd_host, bnd_port = await read_socks_addr(reader, rep[3], timeout)
        except Exception:
            try:
                writer.close()
            except Exception:
                pass
            raise
        if bnd_host in ("0.0.0.0", "::"):
            bnd_host = up.host
        loop = asyncio.get_event_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            sock.connect((bnd_host, bnd_port))
        except Exception:
            sock.close()
            writer.close()
            raise
        return cls(up, reader, writer, sock, on_data)

    async def send(self, host, port, payload):
        loop = asyncio.get_event_loop()
        await loop.sock_sendall(self.sock, build_udp_datagram(host, port, payload))
        self.sent += 1

    async def _recv_loop(self):
        loop = asyncio.get_event_loop()
        while True:
            try:
                data = await loop.sock_recv(self.sock, 65535)
            except Exception:
                return
            parsed = parse_udp_datagram(data)
            if not parsed:
                continue
            host, port, frag, payload = parsed
            if frag:
                continue
            self.recv += 1
            try:
                self.on_data(host, port, payload)
            except Exception:
                pass

    async def close(self):
        try:
            self.task.cancel()
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass
        try:
            self.writer.close()
        except Exception:
            pass


class UdpAssociation:
    """
    UDP ASSOCIATE от телефона: держим UDP-порт на этом компьютере,
    разбираем датаграммы SOCKS5 и передаём их на выход Amnezia.
    Если выход UDP не умеет — DNS уходит по TCP (он поддерживается везде).
    """

    def __init__(self, server, phone_ip):
        self.server = server
        self.phone_ip = phone_ip
        self.phone_addr = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", 0))
        self.sock.setblocking(False)
        self.port = self.sock.getsockname()[1]
        self.up = None
        self.up_failed = False
        self.packets = 0
        self.task = None
        self.closed = False

    def start(self):
        self.task = asyncio.ensure_future(self._from_phone())

    async def _from_phone(self):
        loop = asyncio.get_event_loop()
        while not self.closed:
            try:
                data, addr = await loop.sock_recvfrom(self.sock, 65535)
            except Exception:
                return
            if addr[0] != self.phone_ip:
                continue
            if self.phone_addr is None:
                self.phone_addr = addr
                self.server.log("Relay UDP: телефон %s слушает порт %d" % (addr[0], self.port))
            parsed = parse_udp_datagram(data)
            if not parsed:
                continue
            host, port, frag, payload = parsed
            if frag or not host:
                continue
            self.packets += 1
            await self._dispatch(host, port, payload)

    async def _ensure_up(self):
        if self.up is not None:
            return self.up
        if self.up_failed:
            return None
        for up in sorted(self.server.ups, key=lambda u: u.score()):
            try:
                self.up = await UdpUpstream.open(up, self._to_phone)
                self.server.log("Relay UDP: выход %s" % up.label)
                return self.up
            except Exception as e:
                self.server.log("Relay UDP: %s не умеет UDP (%s)" % (up.label, str(e)[:50]))
                up.note_fail(e)
        self.up_failed = True
        self.server.log("Relay UDP: ни один выход не умеет UDP, DNS пойдёт по TCP")
        return None

    def _to_phone(self, host, port, payload):
        if self.phone_addr is None:
            return
        if len(payload) > 1500:
            payload = payload[:1500]
        try:
            self.sock.sendto(build_udp_datagram(host, port, payload), self.phone_addr)
        except Exception:
            pass

    async def _dispatch(self, host, port, payload):
        up = await self._ensure_up()
        if up is not None:
            try:
                await up.send(host, port, payload)
                return
            except Exception as e:
                self.server.log("Relay UDP: отправка не удалась (%s)" % str(e)[:50])
        if port in DNS_FALLBACK_PORTS:
            asyncio.ensure_future(self._dns_over_tcp(host, port, payload))
        # остальной UDP без выхода просто теряется: приложения вернутся на TCP

    async def _dns_over_tcp(self, host, port, payload):
        try:
            up, r, w = await asyncio.wait_for(
                pick_and_connect(self.server.ups, host, port), 8)
            try:
                w.write(len(payload).to_bytes(2, "big") + payload)
                await w.drain()
                ln = int.from_bytes(await asyncio.wait_for(r.readexactly(2), 6), "big")
                resp = await asyncio.wait_for(r.readexactly(ln), 6)
            finally:
                try:
                    w.close()
                except Exception:
                    pass
            self._to_phone(host, port, resp)
        except Exception as e:
            self.server.log("Relay DNS через TCP: %s" % str(e)[:60])

    async def close(self):
        self.closed = True
        if self.task:
            self.task.cancel()
            self.task = None
        if self.up:
            await self.up.close()
            self.up = None
        try:
            self.sock.close()
        except Exception:
            pass


class RelayServer:
    def __init__(self, cfg, log_fn=None):
        self.cfg = cfg
        self.relay = cfg.get("relay") or {}
        self.ups = []
        self.log = log_fn or (lambda *a: None)
        self.servers = []
        self.conn_count = 0
        self.bytes_total = 0
        self.started_at = None

    def _auth(self):
        """Логин/пароль для клиентов прокси (пусто — без пароля)."""
        return (str(self.relay.get("username") or ""),
                str(self.relay.get("password") or ""))

    @staticmethod
    def _basic_ok(value, user, pwd):
        """Проверка «Basic base64(login:password)» без утечки по времени."""
        import base64
        import hmac
        try:
            raw = base64.b64decode(value.strip()).decode("utf-8", "replace")
        except Exception:
            return False
        got_user, _, got_pwd = raw.partition(":")
        return (hmac.compare_digest(got_user, user)
                and hmac.compare_digest(got_pwd, pwd))

    def _allowed(self):
        return _allowed_networks(self.relay.get("allowed_networks"))

    async def refresh_upstreams(self):
        self.ups = build_upstreams(self.cfg)
        await probe_all(self.ups)

    async def socks_client(self, reader, writer):
        peer = writer.get_extra_info("peername") or ("?", 0)
        if not is_allowed(peer[0], self._allowed()):
            self.log("Relay: отклонён клиент %s (не из разрешённой сети)" % peer[0])
            writer.close()
            return
        try:
            ver, n = await asyncio.wait_for(reader.readexactly(2), 10)
            methods = await asyncio.wait_for(reader.readexactly(n), 10)
            user, pwd = self._auth()
            if user:
                if 0x02 not in methods:
                    writer.write(b"\x05\xff")
                    await writer.drain()
                    writer.close()
                    return
                writer.write(b"\x05\x02")
                await writer.drain()
                _v, ulen = await asyncio.wait_for(reader.readexactly(2), 10)
                got_user = (await asyncio.wait_for(reader.readexactly(ulen), 10)).decode(
                    "utf-8", "replace")
                plen = (await asyncio.wait_for(reader.readexactly(1), 10))[0]
                got_pwd = (await asyncio.wait_for(reader.readexactly(plen), 10)).decode(
                    "utf-8", "replace")
                import hmac
                if not (hmac.compare_digest(got_user, user)
                        and hmac.compare_digest(got_pwd, pwd)):
                    writer.write(b"\x01\x01")
                    await writer.drain()
                    writer.close()
                    self.log("Relay SOCKS5: неверный логин/пароль с %s" % peer[0])
                    return
                writer.write(b"\x01\x00")
                await writer.drain()
            else:
                writer.write(b"\x05\x00")
                await writer.drain()

            head = await asyncio.wait_for(reader.readexactly(4), 10)
            cmd = head[1]
            if cmd == CMD_UDP_ASSOCIATE:
                await self._udp_associate(reader, writer, peer)
                return
            if cmd != 0x01:
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return
            atyp = head[3]
            if atyp == 1:
                host = socket.inet_ntoa(await asyncio.wait_for(reader.readexactly(4), 10))
            elif atyp == 3:
                ln = (await asyncio.wait_for(reader.readexactly(1), 10))[0]
                host = (await asyncio.wait_for(reader.readexactly(ln), 10)).decode()
            else:
                await asyncio.wait_for(reader.readexactly(16), 10)
                host = "::1"
            port = int.from_bytes(await asyncio.wait_for(reader.readexactly(2), 10), "big")

            up, ur, uw = await pick_and_connect(self.ups, host, port)
            self.conn_count += 1
            self.log("Relay SOCKS5: %s → %s (%s)" % (peer[0], host, up.label))
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            await pipe(ur, uw, reader, writer)
        except Exception as e:
            self.log("Relay SOCKS5: соединение с %s закрыто (%s)" % (peer[0], str(e)[:60]))
            try:
                writer.close()
            except Exception:
                pass

    async def _udp_associate(self, reader, writer, peer):
        """UDP ASSOCIATE: телефон шлёт датаграммы на выданный порт этого компьютера."""
        assoc = None
        try:
            assoc = UdpAssociation(self, peer[0])
            assoc.start()
            bind = self.relay.get("bind", "0.0.0.0")
            ip = bind if bind not in ("0.0.0.0", "::") else get_lan_ip()
            writer.write(b"\x05\x00\x00\x01" + socket.inet_aton(ip)
                         + int(assoc.port).to_bytes(2, "big"))
            await writer.drain()
            self.conn_count += 1
            self.log("Relay UDP: ассоциация для %s, порт %d" % (peer[0], assoc.port))
            while True:
                data = await reader.read(1024)
                if not data:
                    break
        except Exception as e:
            self.log("Relay UDP: ассоциация закрыта (%s)" % str(e)[:60])
            try:
                writer.write(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
            except Exception:
                pass
        finally:
            if assoc is not None:
                await assoc.close()
            try:
                writer.close()
            except Exception:
                pass

    async def http_client(self, reader, writer):
        # HTTP CONNECT: как в обычном прокси
        peer = writer.get_extra_info("peername") or ("?", 0)
        if not is_allowed(peer[0], self._allowed()):
            try:
                writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                await writer.drain()
            except Exception:
                pass
            writer.close()
            return
        try:
            line = await asyncio.wait_for(reader.readline(), 15)
            headers = {}
            while True:
                ln = await asyncio.wait_for(reader.readline(), 15)
                if ln in (b"\r\n", b"\n", b""):
                    break
                key, _, val = ln.decode("latin-1").partition(":")
                headers[key.strip().lower()] = val.strip()
            parts = line.decode("latin-1").strip().split()
            method = parts[0].upper()
            target = parts[1]
            if method != "CONNECT":
                body = b"HaswellProxy: relay works only via CONNECT"
                writer.write(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: %d\r\n\r\n%s"
                             % (len(body), body))
                await writer.drain()
                writer.close()
                return
            user, pwd = self._auth()
            if user:
                got = headers.get("proxy-authorization", "")
                ok = (got.lower().startswith("basic ")
                      and self._basic_ok(got[6:], user, pwd))
                if not ok:
                    writer.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                                 b"Proxy-Authenticate: Basic realm=\"HaswellProxy\"\r\n"
                                 b"Content-Length: 0\r\n\r\n")
                    await writer.drain()
                    writer.close()
                    self.log("Relay HTTP: неверный логин/пароль с %s" % peer[0])
                    return
            if ":" in target:
                h, _, p = target.rpartition(":")
                host, port = h, int(p)
            else:
                host, port = target, 443
            up, ur, uw = await pick_and_connect(self.ups, host, port)
            self.conn_count += 1
            self.log("Relay HTTP: %s → %s (%s)" % (peer[0], host, up.label))
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            await pipe(ur, uw, reader, writer)
        except Exception as e:
            self.log("Relay HTTP: закрыто (%s)" % str(e)[:60])
            try:
                writer.close()
            except Exception:
                pass

    async def start(self):
        if not self.ups:
            raise RuntimeError(
                "Общий прокси требует хотя бы один сервер Amnezia с SOCKS-портом.\n"
                "Сначала импортируйте Amnezia (вкладка «Amnezia VPN») и укажите socks_port у сервера.\n"
                "Трафик телефона не пойдёт напрямую через ваш IP.")
        if self.relay.get("require_amnezia", True) and not any("Amnezia" in u.label for u in self.ups):
            raise RuntimeError(
                "Общий прокси настроен работать только через Amnezia, но не нашёл её серверов.\n"
                "Добавьте сервер Amnezia с SOCKS-портом или отключите require_amnezia в конфиге.")
        self.started_at = time.time()
        socks_port = int(self.relay.get("socks_port", 10808))
        http_port = int(self.relay.get("http_port", 10809))
        bind = self.relay.get("bind", "0.0.0.0")
        self.servers.append(await asyncio.start_server(self.socks_client, bind, socks_port, limit=65536))
        self.servers.append(await asyncio.start_server(self.http_client, bind, http_port, limit=65536))
        # Фактические порты (если передан 0 — берём назначенные системой)
        try:
            self.socks_port = self.servers[0].sockets[0].getsockname()[1]
            self.http_port = self.servers[1].sockets[0].getsockname()[1]
        except Exception:
            self.socks_port, self.http_port = socks_port, http_port
        self.log("Relay запущен: SOCKS5 %s:%d, HTTP %s:%d" % (bind, self.socks_port, bind, self.http_port))
        return self.socks_port, self.http_port

    def stop(self):
        for s in self.servers:
            try:
                s.close()
            except Exception:
                pass
        self.servers = []

    def stats(self):
        return {
            "conns": self.conn_count,
            "uptime": int(time.time() - self.started_at) if self.started_at else 0,
            "lan_ip": get_lan_ip(),
            "socks_port": int(self.relay.get("socks_port", 10808)),
            "http_port": int(self.relay.get("http_port", 10809)),
            "upstreams": [{"label": u.label, "ok": u.ok, "type": u.type,
                           "host": u.host, "port": u.port, "err": u.last_err,
                           "ping": round(statistics.median(u.pings), 1) if u.pings else None}
                          for u in self.ups],
        }


if __name__ == "__main__":
    print("LAN IP:", get_lan_ip())
    print("Этот модуль встраивается в HaswellProxy, отдельный запуск не нужен.")


# ============================================================================
# САМОПРОВЕРКА
# ============================================================================

def socks5_selfcheck(host, port, target_host="example.com", target_port=443,
                     username="", password="", timeout=4.0):
    """
    Проверка «от клиента»: SOCKS5-рукопожатие и CONNECT до example.com.

    Возвращает (ok, ms, err). Именно так ведёт себя Telegram: если тут
    получается, значит прокси живой и путь до интернета через него есть.
    """
    import socket as _socket
    import time as _time
    t0 = _time.perf_counter()
    sock = None
    try:
        sock = _socket.create_connection((host, int(port)), timeout=timeout)
        sock.settimeout(timeout)
        methods = b"\x00\x02" if username else b"\x00"
        sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
        resp = sock.recv(2)
        if len(resp) != 2 or resp[0] != 5:
            return False, None, "не SOCKS5"
        if resp[1] == 0x02:
            u, p = username.encode(), password.encode()
            sock.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            auth = sock.recv(2)
            if auth != b"\x01\x00":
                return False, None, "неверный логин/пароль"
        elif resp[1] != 0x00:
            return False, None, "сервер не принял способ входа"
        th = target_host.encode()
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(th)]) + th
                     + int(target_port).to_bytes(2, "big"))
        ans = sock.recv(4)
        if len(ans) < 4 or ans[1] != 0x00:
            code = ans[1] if len(ans) > 1 else "?"
            return False, None, "CONNECT отклонён (код %s)" % code
        ms = (_time.perf_counter() - t0) * 1000
        return True, ms, None
    except _socket.timeout:
        return False, None, "таймаут"
    except OSError as e:
        return False, None, str(e)
    finally:
        try:
            sock.close()
        except Exception:
            pass


def http_selfcheck(host, port, target_host="example.com", target_port=443,
                   username="", password="", timeout=4.0):
    """То же для HTTP-прокси: CONNECT до example.com. (ok, ms, err)."""
    import base64 as _b64
    import socket as _socket
    import time as _time
    t0 = _time.perf_counter()
    sock = None
    try:
        sock = _socket.create_connection((host, int(port)), timeout=timeout)
        sock.settimeout(timeout)
        head = ("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n"
                % (target_host, target_port, target_host, target_port))
        if username:
            token = _b64.b64encode(("%s:%s" % (username, password)).encode()).decode()
            head += "Proxy-Authorization: Basic %s\r\n" % token
        sock.sendall((head + "\r\n").encode())
        line = b""
        while b"\r\n" not in line and len(line) < 200:
            chunk = sock.recv(1)
            if not chunk:
                break
            line += chunk
        if b" 200" in line or b" 2" in line[:12]:
            return True, (_time.perf_counter() - t0) * 1000, None
        if b" 407" in line:
            return False, None, "требует логин/пароль"
        return False, None, line.decode("latin-1").strip()[:60] or "нет ответа"
    except _socket.timeout:
        return False, None, "таймаут"
    except OSError as e:
        return False, None, str(e)
    finally:
        try:
            sock.close()
        except Exception:
            pass


def tunnel_exit_ok(expected_hosts, ip_getter, timeout=5.0):
    """
    Проверка, что Amnezia-туннель на этом ПК действительно включён.

    Берём текущий внешний IP и сверяем с адресами серверов Amnezia: если совпал —
    трафик ПК выходит через VPN, и общий прокси может им пользоваться.
    Возвращает (ok, ip, err).
    """
    try:
        info = ip_getter(timeout=timeout)
    except Exception as e:
        return False, None, "не удалось узнать внешний IP: %s" % str(e)[:60]
    ip = (info or {}).get("ip") if isinstance(info, dict) else None
    if not ip:
        return False, None, "внешний IP не определился (нет интернета?)"
    hosts = {(h or "").strip() for h in expected_hosts if h}
    if not hosts:
        return False, ip, "нет серверов Amnezia для сверки"
    if ip in hosts:
        return True, ip, None
    return False, ip, ("внешний IP %s не совпадает с серверами Amnezia (%s). "
                       "Туннель не поднят" % (ip, ", ".join(sorted(hosts))[:80]))
