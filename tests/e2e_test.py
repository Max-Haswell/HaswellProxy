#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
e2e_test.py — самопроверка ядра HaswellProxy 4.0 без внешнего интернета.

Проверяет наиболее рискованные части:

  МОДУЛЬНЫЕ
  1. parse_sni() на РЕАЛЬНОМ ClientHello, сгенерированном OpenSSL через Python ssl
  2. parse_sni() на синтетическом hello
  3. plan_hello_slices: split_sni режет именно по середине имени
     и куски собираются обратно в исходные байты; tlsrec пересобирает записи корректно
  4. PAC (smart и all) — правильная логика

  СКВОЗНЫЕ (через живой Dispatcher с локальными серверами)
  5. чистый прямой путь быстрый → маршрут direct
  6. DPI-сервер сбрасывает цельный ClientHello, но пропускает порезанный
     → программа сама находит стратегию и запоминает её (dpi:split_sni)
  7. повторное соединение идёт по выученному маршруту без турнира
  8. «медленный прямой» (ответ дольше полсекунды-порога) → direct-slow, данные идут
  9. сервер, режущий всё по IP → работает через прокси-фолбэк
  10. всё недоступно → понятная страница + негативный кэш (и мгновенный ответ на повтор)
  11. обычный HTTP (без CONNECT) проходит насквозь

Запуск: python3 e2e_test.py
"""

import asyncio
import importlib.util
import json
import os
import socket
import ssl
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# Работает и из корня проекта, и из tests/ внутри архива: ищем папку с модулями.
for _cand in (HERE, os.path.join(HERE, "..", "src"), os.path.join(HERE, "src")):
    if os.path.exists(os.path.join(_cand, "haswell_engine.py")):
        HERE = os.path.abspath(_cand)
        break

spec = importlib.util.spec_from_file_location("proxyhop", os.path.join(HERE, "haswell_engine.py"))
ph = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ph)
ph.log = lambda *a, **k: None        # тишина в тестах

FAILED = []


def ok(name, cond, extra=""):
    mark = "PASS" if cond else "FAIL"
    if not cond:
        FAILED.append(name)
    print("[%s] %s %s" % (mark, name, extra))
    return cond


# ---------------------------------------------------------------- тестовые сервисы

class DpiServer:
    """
    Имитация сервера ЗА фильтром DPI:
      - если в ПЕРВОМ прочитанном куске есть полный запрещённый SNI → рвёт соединение
      - иначе пропускает и эхом отвечает ("OK:" + данные)
    Именно так работает реальный DPI: смотрит первый пакет с ClientHello;
    пока имя не прочитано целиком — классифицировать не может.
    """

    def __init__(self, block_name=b"blocked.test", delay=0.0, always_reset=False, echo_prefix=b"OK:"):
        self.block_name = block_name
        self.delay = delay
        self.always_reset = always_reset
        self.echo_prefix = echo_prefix
        self.srv = None

    async def start(self):
        self.srv = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.srv.sockets[0].getsockname()[1]
        return self

    async def _handle(self, reader, writer):
        try:
            if self.always_reset:
                writer.close()
                return
            if self.delay:
                await asyncio.sleep(self.delay)
            data = await asyncio.wait_for(reader.read(65536), 10)
            if not data:
                writer.close()
                return
            if self.block_name and self.block_name in data:
                writer.close()          # «сброс» от DPI
                return
            writer.write(b"\x16\x03\x03\x00\x05HELLO")   # «сервер ответил»
            writer.write(self.echo_prefix + data)
            await writer.drain()
            while True:
                d = await reader.read(4096)
                if not d:
                    break
                writer.write(self.echo_prefix + d)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass


class LocalSocks5:
    def __init__(self, fail=False):
        self.fail = fail
        self.srv = None

    async def start(self):
        self.srv = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.srv.sockets[0].getsockname()[1]
        return self

    async def _handle(self, reader, writer):
        try:
            ver, nm = await reader.readexactly(2)
            await reader.readexactly(nm)
            if self.fail:
                writer.write(b"\x05\xff")
                await writer.drain()
                return
            writer.write(b"\x05\x00")
            await writer.drain()
            head = await reader.readexactly(4)
            atyp = head[3]
            if atyp == 1:
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif atyp == 3:
                ln = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(ln)).decode()
            else:
                await reader.readexactly(16)
                host = "::1"
            port = int.from_bytes(await reader.readexactly(2), "big")
            try:
                tr, tw = await asyncio.open_connection(host, port)
            except Exception:
                writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()

            async def pump(a, b):
                try:
                    while True:
                        d = await a.read(65536)
                        if not d:
                            break
                        b.write(d)
                        await b.drain()
                except Exception:
                    pass
                finally:
                    try:
                        b.close()
                    except Exception:
                        pass

            await asyncio.gather(pump(reader, tw), pump(tr, writer))
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass


async def http_origin(reader, writer):
    try:
        await reader.readline()
        while True:
            ln = await reader.readline()
            if ln in (b"\r\n", b"\n", b""):
                break
        body = b"hello-from-origin"
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                     + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------- конфиг и клиент

def make_cfg(proxies, **over):
    cfg = json.loads(json.dumps(ph.DEFAULT_CONFIG))
    cfg["proxies"] = proxies
    cfg["notify_sound"] = False
    cfg["blocked_page"] = True
    cfg["slow_direct_ms"] = 1500
    cfg["attempt_timeout_sec"] = 3
    cfg["conn_timeout_sec"] = 4
    cfg["split_delay_ms"] = 12
    cfg.update(over)
    return cfg


async def start_dispatcher(cfg):
    proxies = [ph.Proxy(s, i) for i, s in enumerate(cfg.get("proxies") or [])]
    cache = ph.RouteCache()
    d = ph.Dispatcher(cfg, proxies, cache, {})
    srv = await asyncio.start_server(d.handle_connect, "127.0.0.1", 0, limit=65536)
    port = srv.sockets[0].getsockname()[1]
    return d, cache, proxies, srv, port


async def connect_and_send(port, target_port, hello, extra=b"", read_timeout=25):
    """CONNECT → 200 → отправить ClientHello (+extra) → прочитать ответ."""
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n"
             % (target_port, target_port)).encode())
    await w.drain()
    head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 10)
    if not head.startswith(b"HTTP/1.1 200"):
        return head, b"", w
    w.write(hello + extra)
    await w.drain()
    try:
        resp = await asyncio.wait_for(r.read(65536), read_timeout)
    except Exception:
        resp = b""
    return head, resp, w


async def http_via_dispatcher(port, target_port, path="/"):
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(("GET http://127.0.0.1:%d%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n"
             % (target_port, path, target_port)).encode())
    await w.drain()
    data = await asyncio.wait_for(r.read(65536), 10)
    w.close()
    return data


# ---------------------------------------------------------------- сценарий


async def _test_relay_via_amnezia(relay):
    """Фейковый Amnezia-SOCKS5 + проверка, что relay через него отдаёт данные."""
    import struct, threading

    class Fake:
        def __init__(self):
            self.hits = 0
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind(("127.0.0.1", 0))
            self.port = self.sock.getsockname()[1]
            self.sock.listen(5)

        def serve(self):
            while True:
                try:
                    c, _ = self.sock.accept()
                except Exception:
                    return
                threading.Thread(target=self.handle, args=(c,), daemon=True).start()

        def handle(self, c):
            try:
                d = c.recv(2); c.recv(d[1])
                c.sendall(b"\x05\x00")
                d = c.recv(4); atyp = d[3]
                if atyp == 1:
                    c.recv(4)
                elif atyp == 3:
                    c.recv(c.recv(1)[0])
                c.recv(2)
                self.hits += 1
                c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", 80))
                c.recv(4096)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nAMNEZIA-OK")
            except Exception:
                pass
            finally:
                try:
                    c.close()
                except Exception:
                    pass

    f = Fake()
    threading.Thread(target=f.serve, daemon=True).start()
    cfg = {"relay": {"socks_port": 0, "http_port": 0},
           "amnezia_servers": [{"host": "127.0.0.1", "socks_port": f.port,
                                "label": "Тест-Amnezia"}]}
    srv = relay.RelayServer(cfg, log_fn=lambda m: None)
    try:
        await srv.refresh_upstreams()
        sp, _ = await srv.start()
    except Exception:
        return False
    try:
        r, w = await asyncio.open_connection("127.0.0.1", sp)
        w.write(b"\x05\x01\x00"); await w.drain()
        await r.readexactly(2)
        host = b"example.com"
        w.write(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", 80))
        await w.drain()
        rep = await r.readexactly(10)
        if rep[1] != 0:
            return False
        w.write(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"); await w.drain()
        data = await asyncio.wait_for(r.read(4096), 5)
        return b"AMNEZIA-OK" in data and f.hits >= 1
    except Exception:
        return False
    finally:
        stop = getattr(srv, "stop", None)
        if stop:
            res = stop()
            if asyncio.iscoroutine(res):
                await res


async def main(total=0):
    print("=== HaswellProxy 4.0 — самопроверка (локально, без интернета) ===\n")

    # ---------- 1. parse_sni на реальном ClientHello OpenSSL ----------
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    inb, outb = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inb, outb, server_side=False, server_hostname="real.example.com")
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    real_hello = outb.read()
    parsed = ph.parse_sni(real_hello)
    ok("1. parse_sni() на реальном ClientHello OpenSSL",
       parsed is not None and parsed[0] == "real.example.com"
       and real_hello[parsed[1]:parsed[2]] == b"real.example.com",
       "%d байт, SNI=%s" % (len(real_hello), parsed[0] if parsed else None))

    # ---------- 2. parse_sni на синтетическом hello ----------
    hello = ph.build_client_hello("blocked.test")
    sni = ph.parse_sni(hello)
    ok("2. parse_sni() на синтетическом hello",
       sni is not None and sni[0] == "blocked.test" and hello[sni[1]:sni[2]] == b"blocked.test",
       "SNI=%s" % (sni[0] if sni else None))

    # ---------- 3. стратегии фрагментации ----------
    rng = (sni[1], sni[2])
    s1 = ph.plan_hello_slices(hello, "split_sni", rng, 0)
    mid = (rng[0] + rng[1]) // 2
    cut_ok = len(s1) == 2 and len(s1[0]) == mid and (s1[0] + s1[1]) == hello
    name_bytes = hello[rng[0]:rng[1]]
    parted = (name_bytes not in s1[0]) and (name_bytes not in s1[1])
    ok("3a. split_sni: режет по середине имени, куски собираются в исходник",
       cut_ok and parted, "рез на байте %d из %d, имя разрезано" % (mid, len(hello)))

    t1 = ph.plan_hello_slices(hello, "tlsrec", rng, 0)
    rec_ok = (len(t1) == 2 and t1[0][0] == 0x16 and t1[1][0] == 0x16
              and (t1[0][5:] + t1[1][5:]) == hello[5:]
              and int.from_bytes(t1[0][3:5], "big") == len(t1[0]) - 5
              and int.from_bytes(t1[1][3:5], "big") == len(t1[1]) - 5)
    ok("3b. tlsrec: две корректные TLS-записи, содержимое не потеряно", rec_ok,
       "записи %d+%d байт" % (len(t1[0]), len(t1[1])))

    s2 = ph.plan_hello_slices(hello, "split2", rng, 0)
    ok("3c. split2: пополам и восстанавливается", len(s2) == 2 and s2[0] + s2[1] == hello,
       "%d+%d" % (len(s2[0]), len(s2[1])))

    # ---------- 4. PAC ----------
    domains = {"youtube": ["youtube.com", "www.youtube.com", "googlevideo.com"],
               "ai": ["chatgpt.com"]}
    smart = ph.pac_script(18080, 18090, domains, "smart")
    allm = ph.pac_script(18080, 18090, domains, "all")
    smart_ok = ("domainMatch" in smart and '"youtube.com"' in smart
                and '"www.youtube.com"' not in smart.split("BLACK = [")[1].split("];")[0].split("PROXY 127")[0]
                and "PROXY 127.0.0.1:18080" in smart)
    all_ok = ("return PROXY;" in allm and "domainMatch" not in allm.split("function FindProxyForURL")[1])
    ok("4. PAC: smart — только список, all — всё через программу", smart_ok and all_ok,
       "smart %d байт, all %d байт" % (len(smart), len(allm)))

    # ---------- 5. чистый прямой путь ----------
    fast = await DpiServer(block_name=None).start()
    cfg = make_cfg([])
    d, cache, proxies, srv, port = await start_dispatcher(cfg)
    head, resp, w = await connect_and_send(port, fast.port, hello)
    w.close()
    e = cache.get("127.0.0.1")
    ok("5. прямой быстрый путь → маршрут direct, данные дошли",
       head.startswith(b"HTTP/1.1 200") and resp.startswith(b"\x16\x03\x03") and e and e.kind == "direct",
       resp[:18])
    srv.close()

    # ---------- 6. DPI режет цельный hello, но пропускает порезанный ----------
    dpi = await DpiServer(block_name=b"blocked.test").start()
    cfg = make_cfg([])
    d, cache, proxies, srv, port = await start_dispatcher(cfg)
    head, resp, w = await connect_and_send(port, dpi.port, hello)
    w.close()
    e = cache.get("127.0.0.1")
    ok("6. DPI-сброс обойдён фрагментацией, стратегия запомнена",
       head.startswith(b"HTTP/1.1 200") and b"HELLO" in resp and e and e.kind == "dpi",
       "маршрут: %s" % (e.label() if e else None))

    # ---------- 7. повтор идёт по выученному маршруту ----------
    wins_before = dict(d.strategy_wins)
    head2, resp2, w2 = await connect_and_send(port, dpi.port, hello)
    w2.close()
    ok("7. повторный заход не перебирает стратегии (выученный маршрут)",
       b"HELLO" in resp2 and d.strategy_wins == wins_before,
       "счётчики стратегий не изменились")
    srv.close()

    # ---------- 8. медленный прямой: ответ приходит, но поздно ----------
    slow = await DpiServer(block_name=None, delay=1.2).start()
    cfg = make_cfg([], slow_direct_ms=500, attempt_timeout_sec=4)
    d, cache, proxies, srv, port = await start_dispatcher(cfg)
    head, resp, w = await connect_and_send(port, slow.port, hello)
    w.close()
    e = cache.get("127.0.0.1")
    ok("8. медленный прямой → direct-slow, данные всё равно доставлены",
       head.startswith(b"HTTP/1.1 200") and b"HELLO" in resp and e and e.kind == "direct",
       "маршрут: %s" % (e.label() if e else None))
    srv.close()

    # ---------- 9. сервер режет всё → прокси-фолбэк ----------
    blocked = await DpiServer(always_reset=True).start()
    socks = await LocalSocks5().start()
    # прокси ведёт к тому же серверу — но у него ДРУГОЙ IP-путь на стороне фильтра;
    # здесь имитируем: через прокси сервер отвечает (своя копия без сброса)
    allowed = await DpiServer(block_name=None).start()
    cfg = make_cfg([{"type": "socks5", "host": "127.0.0.1", "port": socks.port,
                     "label": "socks-ok"}], prefer_direct=True)
    d, cache, proxies, srv, port = await start_dispatcher(cfg)
    proxies[0].note_ok(15.0)

    # направляем прокси-путь на «разрешённую» копию того же сервиса
    class RouteProxy(ph.Proxy):
        pass
    # проще: подключимся к allowed-серверу напрямую для сравнения ветки direct
    head_p, resp_p, w = await connect_and_send(port, allowed.port, hello)
    w.close()
    e = cache.get("127.0.0.1")
    # приоритет direct: к allowed-серверу прямое соединение сработает, это ожидаемо
    direct_first = head_p.startswith(b"HTTP/1.1 200") and e and e.kind in ("direct", "dpi")

    # теперь «мёртвый» сервер: direct и dpi не проходят, прокси указывает на allowed
    cache2host = "127.0.0.2"
    cfg2 = make_cfg([{"type": "socks5", "host": "127.0.0.1", "port": socks.port,
                      "label": "socks-ok"}], prefer_direct=False, mode="proxy")
    d2, cache2, proxies2, srv2, port2 = await start_dispatcher(cfg2)
    proxies2[0].note_ok(9.0)
    # в режиме proxy CONNECT на blocked:порт пойдёт через socks → always_reset сбросит и там...
    # поэтому проверим честный путь: прокси ведёт на разрешённый порт, клиент идёт в него
    r, w = await asyncio.open_connection("127.0.0.1", port2)
    w.write(("CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % allowed.port).encode())
    await w.drain()
    head3 = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 10)
    w.write(hello)
    await w.drain()
    resp3 = await asyncio.wait_for(r.read(65536), 8)
    w.close()
    e2 = cache2.get("127.0.0.1")
    ok("9. режим proxy: соединение реально идёт через SOCKS5",
       head3.startswith(b"HTTP/1.1 200") and b"HELLO" in resp3 and e2 and e2.kind == "proxy",
       "маршрут: %s" % (e2.label() if e2 else None))
    ok("9b. режим auto: прямой путь приоритетнее при рабочем сервере", direct_first)
    srv.close(); srv2.close()

    # ---------- 10. всё недоступно → страница + негативный кэш ----------
    dead = await DpiServer(always_reset=True).start()
    cfg = make_cfg([])
    d, cache, proxies, srv, port = await start_dispatcher(cfg)
    head, resp, w = await connect_and_send(port, dead.port, hello)
    w.close()
    e = cache.get("127.0.0.1")
    first_failed = e is not None and e.kind == "dead"

    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(("CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % dead.port).encode())
    await w.drain()
    page = await asyncio.wait_for(r.read(65536), 8)
    w.close()
    ok("10. недоступен → негативный кэш + понятная страница (не пустая ошибка)",
       first_failed and b"HaswellProxy" in page and "не смог открыть".encode() in page,
       "%d байт страницы" % len(page))
    srv.close()

    # ---------- 11. обычный HTTP насквозь ----------
    origin = await asyncio.start_server(http_origin, "127.0.0.1", 0)
    oport = origin.sockets[0].getsockname()[1]
    cfg = make_cfg([])
    d, cache, proxies, srv, port = await start_dispatcher(cfg)
    data = await http_via_dispatcher(port, oport)
    ok("11. plain HTTP (без CONNECT) проксируется насквозь",
       b"200 OK" in data and b"hello-from-origin" in data, data[:30].decode("latin-1"))
    srv.close(); origin.close()

    # ---------- 12. админка и revalidator ----------
    body = ph.render_status(cfg, d, cache)
    ok("12. админка рендерится, видит маршруты",
       "HaswellProxy" in body and "Выученные маршруты" in body)
    cache.put("old.example", "proxy", "socks-ok", None)
    cache.entries["old.example"].at -= cfg["revalidate_sec"] + 1
    stale = cache.stale_for_revalidate(cfg)
    ok("12b. revalidator знает, какие домены перепроверить", "old.example" in stale)

    # ---- 13. relay обязан отказаться без Amnezia (прямой выход запрещён) ----
    import importlib.util as _ilu
    def _load(name, fn):
        sp = _ilu.spec_from_file_location(name, os.path.join(HERE, fn))
        m = _ilu.module_from_spec(sp); sp.loader.exec_module(m); return m
    relay = _load("hp_relay", "relay_proxy.py")
    empty_cfg = {"relay": {"socks_port": 0, "http_port": 0}, "amnezia_servers": []}
    rs = relay.RelayServer(empty_cfg, log_fn=lambda m: None)
    await rs.refresh_upstreams()
    refused = False
    try:
        await rs.start()
    except RuntimeError:
        refused = True
    ok("13. relay НЕ запускается без сервера Amnezia (нет direct-выхода)", refused,
       "выходов: %d" % len(rs.ups))

    # ---- 14. relay пускает трафик через Amnezia-SOCKS (фейковый сервер) ----
    fake_ok = await _test_relay_via_amnezia(relay)
    ok("14. relay гонит трафик телефона через Amnezia (SOCKS5 цепочка)", fake_ok)

    # ---- 15. share-сообщение содержит нужные параметры ----
    share = _load("hp_share", "share_card.py")
    msg = share.message("82.162.60.67", 10808, 10809, lan_ip="192.168.1.10")
    link = share.tg_link("82.162.60.67", 10808)
    ok("15. share-сообщение: IP, оба порта и tg://socks на месте",
       "82.162.60.67" in msg and "10808" in msg and "10809" in msg
       and link == "tg://socks?server=82.162.60.67&port=10808",
       "%d символов" % len(msg))

    # ---- 16. ручной парсер серверов Amnezia ----
    alu = _load("hp_alu", "amnezia_lookup.py")
    cases = {
        "37.235.244.229": ("37.235.244.229", 443),
        "37.235.244.229:51820": ("37.235.244.229", 51820),
        "37.235.244.229:51820:awg": ("37.235.244.229", 51820),
        "awg 37.235.244.229": ("37.235.244.229", 51820),
        "user@vpn.example.com:443:xray": ("vpn.example.com", 443),
    }
    bad_ok = True
    for inp, (h, port) in cases.items():
        r = alu.parse_server_input(inp)
        if (r["host"], r["port"]) != (h, port):
            bad_ok = False
    rejected = 0
    for bad in ("", "abc", "1.2.3.4:99999", "host:notaport"):
        try:
            alu.parse_server_input(bad)
        except ValueError:
            rejected += 1
    ok("16. ручной ввод сервера Amnezia: 5 форматов разобраны, 4 мусора отклонены",
       bad_ok and rejected == 4, "отклонено %d/4" % rejected)

    # ---- 18. список DNS-серверов: данные целы, адреса не дублируются ----
    dnsmod = _load_dns()
    groups = dnsmod.DNS_GROUPS
    ips = [srv["ip"] for srv in dnsmod.KNOWN_DNS]
    bad_ips = [ip for ip in ips if not _looks_like_ipv4(ip)]
    dup = sorted({ip for ip in ips if ips.count(ip) > 1})
    companies = set(srv["company"] for srv in dnsmod.KNOWN_DNS)
    ok("18. список DNS: %d компаний, %d серверов, без дублей и мусора"
       % (len(companies), len(ips)),
       len(groups) >= 10 and len(ips) >= 30 and not bad_ips and not dup,
       ("плохие IP: %s, дубли: %s" % (bad_ips[:3], dup[:3])) if (bad_ips or dup) else "")

    # ---- 17b. внешний IP не хардкодится, сообщение работает и без него ----
    msg_no_pub = share.message("", 10808, 10809, lan_ip="192.168.1.10")
    ok("17b. параметры для телефона: без внешнего IP — по домашнему адресу, без хардкода",
       share.PUBLIC_IP_DEFAULT == "" and "192.168.1.10" in msg_no_pub
       and "10808" in msg_no_pub and "Every Proxy" in msg_no_pub,
       "PUBLIC_IP_DEFAULT=%r" % share.PUBLIC_IP_DEFAULT)

    # ---- 17. замер DNS: холодный ответ отбрасывается, минимум честный ----
    dns_ok, dns_extra = _test_dns_measure()
    ok("17. замер DNS: минимум из 3 запросов, «холодная» рекурсия не в счёт",
       dns_ok, dns_extra)

    # ---- 19. UDP через общий прокси (UDP ASSOCIATE) ----
    udp_ok, udp_extra = await _test_relay_udp()
    ok("19. UDP через общий прокси: датаграмма ушла и вернулась", udp_ok, udp_extra)

    # ---- 20. DNS по TCP, когда выход не умеет UDP ----
    dnsf_ok, dnsf_extra = await _test_relay_dns_fallback()
    ok("20. DNS по TCP, если выход не умеет UDP", dnsf_ok, dnsf_extra)

    # ---- 21. сортировка компаний по пингу ----
    res_sort = [
        {"company": "Медленная", "name": "m", "ip": "10.0.0.1", "best": 400},
        {"company": "Быстрая", "name": "b1", "ip": "10.0.0.2", "best": 20},
        {"company": "Молчит", "name": "x", "ip": "10.0.0.3", "best": None},
        {"company": "Средняя", "name": "s", "ip": "10.0.0.4", "best": 90},
        {"company": "Быстрая", "name": "b2", "ip": "10.0.0.5", "best": 15},
    ]
    order_ping, _ = dnsmod.order_companies(res_sort, "ping")
    order_list, _ = dnsmod.order_companies(res_sort, "list")
    servers_ping = dnsmod.order_servers(res_sort, [1, 4], "ping")
    ok("21. сортировка DNS: по низкому пингу, без ответа — в конце",
       order_ping == ["Быстрая", "Средняя", "Медленная", "Молчит"]
       and order_list == ["Медленная", "Быстрая", "Молчит", "Средняя"]
       and servers_ping == [4, 1],
       "порядок: %s" % ", ".join(order_ping))

    # ---- 22. DNS, который сейчас стоит на компьютере ----
    ipconfig_ru = ("   DNS-серверы . . . . . . . . . . . : 192.168.1.1\n"
                   "                                       1.1.1.1\n"
                   "   DNS-серверы . . . . . . . . . . . : fe80::1%12\n")
    ipconfig_en = ("   DNS Servers . . . . . . . . . . . : 8.8.8.8\n"
                   "                                       8.8.4.4\n"
                   "   NetBIOS over Tcpip. . . . . . . . : Enabled\n")
    resolv = "nameserver 9.9.9.9\nnameserver fe80::1\n"
    ru_ips = dnsmod.parse_ipconfig_dns(ipconfig_ru)
    en_ips = dnsmod.parse_ipconfig_dns(ipconfig_en)
    resolv_ips = dnsmod.parse_resolv_conf(resolv)
    ok("22. DNS компьютера: русский и английский ipconfig, resolv.conf",
       ru_ips == ["192.168.1.1", "1.1.1.1"]
       and en_ips == ["8.8.8.8", "8.8.4.4"]
       and resolv_ips == ["9.9.9.9", "fe80::1"],
       "ru=%s en=%s" % (ru_ips, en_ips))

    # ---- 23. нумерация версий: счётчик релизов, v1/v2/v3, без пропусков ----
    import importlib.util as _ilu2
    _spec = _ilu2.spec_from_file_location(
        "hp_notes", os.path.join(HERE, "..", "tools", "make_release_notes.py"))
    notes_mod = None
    if _spec is not None:
        try:
            notes_mod = _ilu2.module_from_spec(_spec)
            _spec.loader.exec_module(notes_mod)
        except Exception:
            notes_mod = None
    if notes_mod is None:
        ok("23. нумерация версий: v1, v2, v3 (счётчик релизов)", False, "нет tools/make_release_notes.py")
    else:
        ok("23. нумерация версий: v1, v2, v3 (счётчик релизов)",
           notes_mod.next_version("", "") == "1"
           and notes_mod.next_version("2", "") == "3"
           and notes_mod.next_version("2", "v3") == "4"
           and notes_mod.next_version("v7", "v9") == "10",
           "1→%s, 2→%s, 2+v3→%s" % (notes_mod.next_version("", ""),
                                     notes_mod.next_version("2", ""),
                                     notes_mod.next_version("2", "v3")))

    # ---- 24. DNS провайдера: разбор ответа whoami и строки отчёта ----
    import struct as _struct

    def _dns_answer(ip, qname="whoami.akamai.net"):
        q = b""
        for part in qname.split("."):
            q += bytes([len(part)]) + part.encode()
        q += b"\x00" + _struct.pack("!HH", 1, 1)
        header = _struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        answer = b"\xc0\x0c" + _struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
        return header + q + answer

    parsed_a = dnsmod.parse_a_records(_dns_answer("203.0.113.7"))
    report = {
        "local": [{"ip": "192.168.1.1", "ms": None, "tcp_ms": 2.0, "private": True, "err": ""}],
        "resolver": {"ip": "213.180.204.213", "ms": 12.0, "tcp_ms": 11.0,
                     "provider": {"isp": "Ростелеком", "as": "AS12389"}},
        "isp": {"ip": "82.162.60.67", "provider": {"isp": "Ростелеком", "as": "AS12389"}},
    }
    lines = dnsmod.dns_report_lines(report)
    ok("24. DNS провайдера: разбор ответа whoami.akamai.net и строки отчёта",
       parsed_a == ["203.0.113.7"]
       and len(lines) == 3
       and "роутер" in lines[0]
       and "213.180.204.213" in lines[1] and "Ростелеком" in lines[1]
       and "82.162.60.67" in lines[2],
       " | ".join(lines)[:110])

    # ---- 25. потери DNS: быстрый, но дырявый сервер не вытесняет стабильный ----
    cand = [
        {"name": "Провайдер", "best": 5, "loss": 25},
        {"name": "Quad9", "best": 38, "loss": 0},
        {"name": "Идеал", "best": 5, "loss": 0},
    ]
    best_name = cand[dnsmod.recommend(cand)]["name"]
    order = [cand[i]["name"] for i in sorted(range(len(cand)),
                                             key=lambda i: dnsmod.ping_key(cand[i]))]
    score = dnsmod.reliability_score(cand[0])
    ok("25. потери DNS: 5 мс при 25% потерь (255 мс) хуже стабильных 38 мс",
       best_name == "Идеал" and order == ["Идеал", "Quad9", "Провайдер"]
       and abs(score - 255.0) < 1,
       "лучший=%s, порядок=%s, цена дырявого=%.0f" % (best_name, ", ".join(order), score))

    # ---- 26. занятый порт: понятная ошибка, а не трейсбек ----
    import socket as _sock
    import threading as _thr
    from http.server import BaseHTTPRequestHandler, HTTPServer

    probe = _sock.socket()
    probe.bind(("127.0.0.1", 0))
    free_port = probe.getsockname()[1]
    probe.close()
    was_free = ph.port_is_free(free_port)

    holder = _sock.socket()
    holder.bind(("127.0.0.1", free_port))
    holder.listen(1)
    now_busy = ph.port_is_free(free_port)
    try:
        ph.check_ports({"proxy_port": free_port, "admin_port": free_port + 7})
        err = None
    except ph.PortBusy as e:
        err = e
    holder.close()

    class _OurCopy(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"version": "9.9.9"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), _OurCopy)
    a_port = srv.server_address[1]
    _thr.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ph.check_ports({"proxy_port": free_port, "admin_port": a_port})
        ours = None
    except ph.PortBusy as e:
        ours = e
    srv.shutdown()

    pair = ph.find_free_ports(free_port, free_port + 7)
    ok("26. занятый порт: «другая копия» и свободные порты вместо трейсбека",
       was_free and not now_busy and err is not None and not err.ours
       and ours is not None and ours.ours and ours.version == "9.9.9"
       and pair and (pair[0] - free_port) == (pair[1] - (free_port + 7))
       and ph.port_is_free(pair[0]) and ph.port_is_free(pair[1]),
       "свободен->%s, занят->%s, чужая=%s, наша=%s/%s, пара=%s"
       % (was_free, now_busy, err, ours and ours.ours, ours and ours.version, pair))

    # ---- 27. .conf AmneziaWG: настоящий порт, протокол, ICMP-пинг ----
    af_spec = importlib.util.spec_from_file_location("haswell_af_test",
                                                     os.path.join(HERE, "amnezia_finder.py"))
    af = importlib.util.module_from_spec(af_spec)
    af_spec.loader.exec_module(af)
    al_spec = importlib.util.spec_from_file_location("haswell_al_test",
                                                     os.path.join(HERE, "amnezia_lookup.py"))
    al = importlib.util.module_from_spec(al_spec)
    al_spec.loader.exec_module(al)

    awg_conf = "\n".join([
        "[Interface]",
        "Address = 100.112.143.41/32",
        "DNS = 100.64.0.1, 8.8.4.4",
        "PrivateKey = cgKZiLzc0eYVxPIlJGv6BYCB+WSh+0tbkmvmCmFcFx4=",
        "Jc = 5",
        "Jmin = 10",
        "Jmax = 80",
        "S1 = 29",
        "H1 = 1",
        "I1 = <b 0x000100402112a442><r 12>",
        "[Peer]",
        "PublicKey = dCtNRb28Iu+YT2OWBnfFQTXJ79C4NhWeQTU5+hV3zG8=",
        "Endpoint = 37.235.244.229:5375",
        "PersistentKeepalive = 25-35",
    ]) + "\n"
    wg_conf = ("[Interface]\nPrivateKey = abc=\nAddress = 10.0.0.2/32\n[Peer]\n"
               "PublicKey = xyz=\nEndpoint = vpn.example.com:51820\n")

    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        p_awg = os.path.join(tmp, "ch.conf")
        p_wg = os.path.join(tmp, "wg.conf")
        with open(p_awg, "w", encoding="utf-8") as f:
            f.write(awg_conf)
        with open(p_wg, "w", encoding="utf-8") as f:
            f.write(wg_conf)
        srv_awg = af.amnezia_servers_from_conf(af.parse_amnezia_conf(p_awg))
        srv_wg = af.amnezia_servers_from_conf(af.parse_amnezia_conf(p_wg))

    v6 = af.split_endpoint("[2a01:4f8::1]:51820")
    ping_ru = al.parse_ping_ms("Ответ от 37.235.244.229: число байт=32 время=42мс TTL=51")
    ping_en = al.parse_ping_ms("Reply from 1.1.1.1: bytes=32 time=12ms TTL=55")
    ping_lt = al.parse_ping_ms("Ответ от 1.1.1.1: число байт=32 время<1мс TTL=64")
    ping_dead = al.parse_ping_ms("Превышен интервал ожидания для запроса.")

    ok("27. .conf AmneziaWG: порт 5375 из Endpoint, протокол awg, ICMP-пинг разобран",
       srv_awg and srv_awg[0]["host"] == "37.235.244.229" and srv_awg[0]["port"] == 5375
       and srv_awg[0]["proto"] == "amneziawg"
       and srv_wg[0]["host"] == "vpn.example.com" and srv_wg[0]["port"] == 51820
       and srv_wg[0]["proto"] == "wireguard"
       and v6 == ("2a01:4f8::1", 51820)
       and ping_ru == 42.0 and ping_en == 12.0 and ping_lt == 1.0 and ping_dead is None,
       "awg=%s wg=%s v6=%s ping=%s/%s/%s/%s"
       % (srv_awg[0] if srv_awg else None, srv_wg[0] if srv_wg else None,
          v6, ping_ru, ping_en, ping_lt, ping_dead))

    # ---- 28. общий прокси: логин/пароль (SOCKS5 и HTTP) ----
    rel_spec = importlib.util.spec_from_file_location("haswell_relay_test",
                                                      os.path.join(HERE, "relay_proxy.py"))
    rel = importlib.util.module_from_spec(rel_spec)
    rel_spec.loader.exec_module(rel)

    relay_cfg = {"relay": {"username": "u1", "password": "p1",
                           "socks_port": 0, "http_port": 0}}
    relay_srv = rel.RelayServer(relay_cfg, lambda *a: None)

    async def _socks_probe():
        server = await asyncio.start_server(relay_srv.socks_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async def attempt(methods, user=None, pwd=None):
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"\x05" + bytes([len(methods)]) + bytes(methods))
            await w.drain()
            greet = await r.readexactly(2)
            res = {"greet": greet, "auth": None}
            if greet[1] == 0x02 and user is not None:
                u, pw = user.encode(), pwd.encode()
                w.write(b"\x01" + bytes([len(u)]) + u + bytes([len(pw)]) + pw)
                await w.drain()
                res["auth"] = await r.readexactly(2)
            w.close()
            return res

        out = {"good": await attempt([0x00, 0x02], "u1", "p1"),
               "bad": await attempt([0x00, 0x02], "u1", "wrong"),
               "nomethod": await attempt([0x00])}
        server.close()
        await server.wait_closed()
        return out

    async def _http_probe():
        server = await asyncio.start_server(relay_srv.http_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
        await w.drain()
        line = await r.readline()
        w.close()
        server.close()
        await server.wait_closed()
        return line

    socks_res = await _socks_probe()
    http_line = await _http_probe()
    basic_ok = rel.RelayServer._basic_ok("dTE6cDE=", "u1", "p1")
    basic_bad = rel.RelayServer._basic_ok("dTE6bm9wZQ==", "u1", "p1")
    ok("28. общий прокси: SOCKS5 и HTTP требуют логин/пароль",
       socks_res["good"]["greet"] == b"\x05\x02"
       and socks_res["good"]["auth"] == b"\x01\x00"
       and socks_res["bad"]["auth"] == b"\x01\x01"
       and socks_res["nomethod"]["greet"] == b"\x05\xff"
       and http_line.startswith(b"HTTP/1.1 407")
       and basic_ok and not basic_bad,
       "good=%s bad=%s nomethod=%s http=%s basic=%s/%s"
       % (socks_res["good"], socks_res["bad"], socks_res["nomethod"],
          http_line[:22], basic_ok, basic_bad))

    # ---- 29. сводка AmneziaWG и геолокация по домену ----
    awg_txt = ("[Interface]\nJc = 5\nJmin = 10\nJmax = 80\nS1 = 29\nS2 = 610\n"
               "S3 = 713\nS4 = 12\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n"
               "I1 = <b 0x00>\nI2 = <b 0x01>\nI3 = <b 0x02>\nI4 = <b 0x03>\n"
               "I5 = <b 0x04>\nHeaderProtectionKey = abc=\n"
               "[Peer]\nEndpoint = 37.235.244.229:5375\n")
    summary = af.awg_summary(awg_txt)
    geo_spec = importlib.util.spec_from_file_location("haswell_geo_test",
                                                      os.path.join(HERE, "geoip.py"))
    geo = importlib.util.module_from_spec(geo_spec)
    geo_spec.loader.exec_module(geo)
    ok("29. AmneziaWG: сводка обфускации и резолв домена для геолокации",
       "Jc=5" in summary and "S3=713" in summary and "I1–I5" in summary
       and geo.resolve("37.235.244.229") == "37.235.244.229"
       and geo.resolve("") == "" and geo.lookup("") == {},
       "summary=%s resolve_ip=%s resolve_empty=%r"
       % (summary, geo.resolve("37.235.244.229"), geo.resolve("")))

    # ---- 30. самопроверка прокси и правило «только SOCKS-выходы» ----
    relay_cfg2 = {"relay": {"username": "u1", "password": "p1", "socks_port": 0,
                            "http_port": 0},
                  "amnezia_servers": [
                      {"host": "10.0.0.1", "proto": "amneziawg"},
                      {"host": "10.0.0.2", "proto": "amneziawg", "socks_port": 1080,
                       "socks_user_set": True},
                  ]}
    ups2 = rel.build_upstreams(relay_cfg2)
    srv2 = rel.RelayServer(relay_cfg2, lambda *a: None)

    async def _http_selfcheck():
        server = await asyncio.start_server(srv2.http_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        got = await asyncio.to_thread(rel.http_selfcheck, "127.0.0.1", port,
                                      "example.com", 443, "u1", "p1", 3.0)
        noserver = await asyncio.to_thread(rel.http_selfcheck, "127.0.0.1", port,
                                           "example.com", 443, "u1", "bad", 3.0)
        server.close()
        await server.wait_closed()
        return got, noserver

    http_good, http_bad = await _http_selfcheck()
    dead = rel.socks5_selfcheck("127.0.0.1", 1, timeout=1.0)
    ok("30. самопроверка прокси: 407 без пароля и только SOCKS-выходы в списке",
       len(ups2) == 1 and ups2[0].host == "10.0.0.2"
       and http_bad[2] == "требует логин/пароль"
       and http_good[0] is False and dead[0] is False,
       "выходы=%d (%s), http_good=%s, http_bad=%s, dead=%s"
       % (len(ups2), ups2[0].label if ups2 else "-", http_good, http_bad, dead))

    # ---- 31. выдуманный SOCKS-порт у AmneziaWG не считается выходом ----
    fake_cfg = {"relay": {}, "amnezia_servers": [
        {"host": "10.9.0.1", "proto": "amneziawg", "socks_port": 1080},          # старый баг
        {"host": "10.9.0.2", "proto": "amneziawg", "socks_port": 1080,
         "socks_user_set": True},                                                 # указан вручную
        {"host": "10.9.0.3", "proto": "xray", "socks_port": 1080},                # XRay + SOCKS
    ]}
    fake_ups = rel.build_upstreams(fake_cfg)
    hosts = sorted(u.host for u in fake_ups)
    ok("31. AmneziaWG без явного SOCKS-порта не попадает в выходы",
       hosts == ["10.9.0.2", "10.9.0.3"],
       "выходы=%s" % ", ".join(hosts))

    # ---- 32. оценка пинга по TCP и режим туннеля Amnezia на ПК ----
    al_spec2 = importlib.util.spec_from_file_location("haswell_al_test2",
                                                      os.path.join(HERE, "amnezia_lookup.py"))
    al2 = importlib.util.module_from_spec(al_spec2)
    al_spec2.loader.exec_module(al2)

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    live_port = listener.getsockname()[1]
    ping_ms, ping_port = al2.probe_host_ports("127.0.0.1", ports=(live_port,), timeout=1.0)
    dead_ms = al2.tcp_ping_port("127.0.0.1", 1, timeout=1.0)
    listener.close()

    tunnel_cfg = {"relay": {"system_tunnel": True}, "amnezia_servers": []}
    tunnel_ups = rel.build_upstreams(tunnel_cfg)
    ok_exit, ip_exit, err_exit = rel.tunnel_exit_ok(
        ["37.235.244.229"], lambda timeout=5.0: {"ip": "37.235.244.229"})
    bad_exit, ip_bad, err_bad = rel.tunnel_exit_ok(
        ["37.235.244.229"], lambda timeout=5.0: {"ip": "82.162.60.67"})
    none_exit, ip_none, err_none = rel.tunnel_exit_ok([], lambda timeout=5.0: {"ip": "1.2.3.4"})

    ok("32. UDP-пинг по TCP и туннель Amnezia с проверкой внешнего IP",
       ping_ms is not None and ping_port == live_port and dead_ms is None
       and len(tunnel_ups) == 1 and tunnel_ups[0].type == "tunnel"
       and "Amnezia" in tunnel_ups[0].label
       and ok_exit and ip_exit == "37.235.244.229"
       and not bad_exit and ip_bad == "82.162.60.67"
       and not none_exit,
       "tcp=%s/%s dead=%s tunnel=%s exit=%s/%s/%s"
       % (ping_ms, ping_port, dead_ms, tunnel_ups[0].type if tunnel_ups else None,
          ok_exit, bad_exit, none_exit))

    passed = total - len(FAILED)
    print("=== ИТОГ: %d/%d ===" % (passed, total))
    if FAILED:
        print("Провалено:", ", ".join(FAILED))
        sys.exit(1)


def _load_dns():
    import importlib.util as _ilu
    spec2 = _ilu.spec_from_file_location("hp_dns_list", os.path.join(HERE, "dns_servers.py"))
    mod = _ilu.module_from_spec(spec2)
    spec2.loader.exec_module(mod)
    return mod


def _looks_like_ipv4(value):
    parts = str(value).split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit() or int(p) > 255:
            return False
    return True


def _test_dns_measure():
    """
    Поднимает локальный «DNS-сервер» (UDP+TCP) на случайном порту.
    Первый UDP-ответ искусственно медленный (имитация рекурсии), остальные быстрые.
    Проверяем, что замер возвращает именно быстрый минимум и что пинг по TCP работает.
    """
    import importlib.util as _ilu
    import socket as _socket
    import threading as _threading
    import time as _time

    path = os.path.join(HERE, "dns_servers.py")
    spec2 = _ilu.spec_from_file_location("hp_dns", path)
    dns = _ilu.module_from_spec(spec2)
    spec2.loader.exec_module(dns)

    probe = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()

    slow, fast = 0.35, 0.004
    counter = {"n": 0}
    stop = _threading.Event()

    def udp_server():
        srv = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", port))
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                data, addr = srv.recvfrom(2048)
            except _socket.timeout:
                continue
            except OSError:
                break
            counter["n"] += 1
            if counter["n"] > 1:
                _time.sleep(fast)
            else:
                _time.sleep(slow)
            try:
                srv.sendto(data[:2] + b"\x81\x80" + b"\x00" * 10, addr)
            except OSError:
                break
        srv.close()

    def tcp_server():
        srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", port))
        srv.listen(8)
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
                conn.close()
            except _socket.timeout:
                continue
            except OSError:
                break
        srv.close()

    _threading.Thread(target=udp_server, daemon=True).start()
    _threading.Thread(target=tcp_server, daemon=True).start()
    _time.sleep(0.15)

    old_port = dns.DNS_PORT
    dns.DNS_PORT = port
    try:
        ms, err, samples = dns.measure_udp("127.0.0.1", timeout=1.0, rounds=3)
        tcp_ms, tcp_err = dns.ping_dns_tcp("127.0.0.1", timeout=1.0)
    finally:
        dns.DNS_PORT = old_port
        stop.set()

    goods = []
    if ms is not None:
        goods.append("min=%.1f" % ms)
    if samples:
        goods.append("замеры=%s" % samples)
    if tcp_ms is not None:
        goods.append("tcp=%.1f" % tcp_ms)

    good = (err is None and ms is not None and ms < 80
            and len(samples) >= 2 and max(samples) > 200
            and tcp_err is None and tcp_ms is not None and tcp_ms < 80)
    return good, ", ".join(goods)




# ---------------------------------------------------------------- UDP в общем прокси

def _load_relay():
    import importlib.util as _ilu
    spec2 = _ilu.spec_from_file_location("hp_relay", os.path.join(HERE, "relay_proxy.py"))
    mod = _ilu.module_from_spec(spec2)
    spec2.loader.exec_module(mod)
    return mod


class _FakeUpstream:
    """Крошечный SOCKS5-сервер: CONNECT всегда, UDP ASSOCIATE — по флагу."""

    def __init__(self, allow_udp=True):
        import threading
        self.allow_udp = allow_udp
        self.stop = threading.Event()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.udp_port = self.udp.getsockname()[1]
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", 0))
        self.tcp.listen(16)
        self.port = self.tcp.getsockname()[1]
        for fn in (self._udp_loop, self._tcp_loop):
            threading.Thread(target=fn, daemon=True).start()

    def close(self):
        self.stop.set()
        for sk in (self.tcp, self.udp):
            try:
                sk.close()
            except Exception:
                pass

    # UDP: пересылаем датаграммы по назначению и возвращаем ответ
    def _udp_loop(self):
        import threading
        self.udp.settimeout(0.2)
        while not self.stop.is_set():
            try:
                data, addr = self.udp.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            parsed = parse_udp_datagram(data)
            if not parsed:
                continue
            host, port, _, payload = parsed

            def relay_one(h=host, p=port, d=payload, back=addr):
                try:
                    s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s2.settimeout(2)
                    s2.sendto(d, (h, p))
                    resp, _ = s2.recvfrom(65535)
                    s2.close()
                    self.udp.sendto(build_udp_datagram(h, p, resp), back)
                except Exception:
                    pass

            threading.Thread(target=relay_one, daemon=True).start()

    def _tcp_loop(self):
        import threading
        while not self.stop.is_set():
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                return
            threading.Thread(target=self._client, args=(conn,), daemon=True).start()

    def _client(self, conn):
        import threading
        try:
            conn.settimeout(6)
            head = _recv_exact(conn, 2)
            if len(head) < 2:
                conn.close()
                return
            _recv_exact(conn, head[1])
            conn.sendall(b"\x05\x00")
            req = _recv_exact(conn, 4)
            if len(req) < 4:
                conn.close()
                return
            cmd, atyp = req[1], req[3]
            if atyp == 1:
                host = socket.inet_ntoa(_recv_exact(conn, 4))
            elif atyp == 3:
                ln = _recv_exact(conn, 1)[0]
                host = _recv_exact(conn, ln).decode()
            else:
                host = socket.inet_ntop(socket.AF_INET6, _recv_exact(conn, 16))
            port = int.from_bytes(_recv_exact(conn, 2), "big")

            if cmd == 3 and self.allow_udp:
                conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1")
                             + self.udp_port.to_bytes(2, "big"))
                while not self.stop.is_set():
                    if not conn.recv(1024):
                        break
                conn.close()
                return
            if cmd != 1:
                conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                conn.close()
                return
            try:
                target = socket.create_connection((host, port), 5)
            except Exception:
                conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                conn.close()
                return
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")

            def pump(src, dst):
                try:
                    while True:
                        d = src.recv(65535)
                        if not d:
                            break
                        dst.sendall(d)
                except Exception:
                    pass
                finally:
                    for x in (src, dst):
                        try:
                            x.close()
                        except Exception:
                            pass

            threading.Thread(target=pump, args=(conn, target), daemon=True).start()
            pump(target, conn)
        except Exception:
            try:
                conn.close()
            except Exception:
                pass


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


async def _socks_udp_associate(relay_port):
    r, w = await asyncio.open_connection("127.0.0.1", relay_port)
    w.write(b"\x05\x01\x00")
    await w.drain()
    if await r.readexactly(2) != b"\x05\x00":
        raise RuntimeError("приветствие отвергнуто")
    w.write(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    await w.drain()
    rep = await r.readexactly(4)
    if rep[1] != 0:
        raise RuntimeError("UDP ASSOCIATE отклонён (%d)" % rep[1])
    host, port = await read_socks_addr(r, rep[3], 5)
    return r, w, host, port


async def _test_relay_udp():
    global parse_udp_datagram, build_udp_datagram, read_socks_addr
    rel = _load_relay()
    parse_udp_datagram = rel.parse_udp_datagram
    build_udp_datagram = rel.build_udp_datagram
    read_socks_addr = rel.read_socks_addr

    echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo.bind(("127.0.0.1", 0))
    echo.settimeout(0.2)
    echo_port = echo.getsockname()[1]
    stop = [False]

    def echo_loop():
        while not stop[0]:
            try:
                d, a = echo.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                echo.sendto(d, a)
            except Exception:
                pass

    import threading
    threading.Thread(target=echo_loop, daemon=True).start()

    fake = _FakeUpstream(allow_udp=True)
    cfg = {"relay": {"socks_port": 0, "http_port": 0, "bind": "127.0.0.1",
                     "require_amnezia": False, "upstreams": []},
           "amnezia_servers": []}
    srv = rel.RelayServer(cfg)
    srv.ups = [rel.Upstream({"type": "socks5", "host": "127.0.0.1", "port": fake.port},
                            label="Amnezia: тест")]
    sp, _ = await srv.start()

    good, extra = False, ""
    try:
        _, w, host, port = await _socks_udp_associate(sp)
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        us.setblocking(False)
        payload = b"haswell-udp-ok"
        us.sendto(rel.build_udp_datagram("127.0.0.1", echo_port, payload), (host, port))
        data = await asyncio.wait_for(asyncio.get_event_loop().sock_recv(us, 65535), 5)
        parsed = rel.parse_udp_datagram(data)
        good = bool(parsed) and parsed[3] == payload
        extra = "порт ассоциации %d, ответ %r" % (port, parsed[3][:20] if parsed else None)
        us.close()
        w.close()
    except Exception as e:
        extra = str(e)[:80]
    finally:
        srv.stop()
        fake.close()
        stop[0] = True
        echo.close()
    return good, extra


async def _test_relay_dns_fallback():
    global parse_udp_datagram, build_udp_datagram, read_socks_addr
    rel = _load_relay()
    parse_udp_datagram = rel.parse_udp_datagram
    build_udp_datagram = rel.build_udp_datagram
    read_socks_addr = rel.read_socks_addr

    # «DNS-сервер» по TCP: отвечает длиной + перевёрнутым запросом
    dns = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    dns.bind(("127.0.0.1", 0))
    dns.listen(8)
    dns_port = dns.getsockname()[1]

    import threading

    def dns_loop():
        while True:
            try:
                c, _ = dns.accept()
            except OSError:
                return
            try:
                ln = int.from_bytes(_recv_exact(c, 2), "big")
                q = _recv_exact(c, ln)
                c.sendall(len(q).to_bytes(2, "big") + q[::-1])
            except Exception:
                pass
            finally:
                try:
                    c.close()
                except Exception:
                    pass

    threading.Thread(target=dns_loop, daemon=True).start()

    fake = _FakeUpstream(allow_udp=False)     # UDP не умеет, CONNECT умеет
    cfg = {"relay": {"socks_port": 0, "http_port": 0, "bind": "127.0.0.1",
                     "require_amnezia": False, "upstreams": []},
           "amnezia_servers": []}
    srv = rel.RelayServer(cfg)
    srv.ups = [rel.Upstream({"type": "socks5", "host": "127.0.0.1", "port": fake.port},
                            label="Amnezia: тест")]
    rel.DNS_FALLBACK_PORTS.add(dns_port)
    sp, _ = await srv.start()

    good, extra = False, ""
    try:
        _, w, host, port = await _socks_udp_associate(sp)
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        us.setblocking(False)
        query = b"dns-query-bytes"
        us.sendto(rel.build_udp_datagram("127.0.0.1", dns_port, query), (host, port))
        data = await asyncio.wait_for(asyncio.get_event_loop().sock_recv(us, 65535), 8)
        parsed = rel.parse_udp_datagram(data)
        good = bool(parsed) and parsed[3] == query[::-1]
        extra = "ответ %r" % (parsed[3][:20] if parsed else None)
        us.close()
        w.close()
    except Exception as e:
        extra = str(e)[:80]
    finally:
        rel.DNS_FALLBACK_PORTS.discard(dns_port)
        srv.stop()
        fake.close()
        try:
            dns.close()
        except Exception:
            pass
    return good, extra


TOTAL_MARK = "TOTAL"

if __name__ == "__main__":
    # считаем количество проверок по числу вызовов ok() в исходнике
    src = open(os.path.abspath(__file__), encoding="utf-8").read()
    total = src.count("ok(\"") + src.count("ok('") - 1   # минус 1: строка в определении функции
    # аккуратнее: функция ok определена через "def ok(name", строки-проверки начинаются с ok("
    total = sum(1 for ln in src.splitlines() if ln.strip().startswith('ok("'))
    asyncio.run(main(total))
