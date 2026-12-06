#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
portforward.py — проброс портов через UPnP и подсказки по настройке роутера.

Зачем это нужно пользователю:
  Если телефон подключается к прокси по ВНЕШНЕМУ (статистическому) IP,
  роутер должен пересылать входящие соединения на ваш компьютер.
  Этот модуль:
    1) Пытается сделать это автоматически через UPnP (если роутер поддерживает) —
       одна кнопка в интерфейсе.
    2) Даёт точную инструкцию, что ввести в роутере, если UPnP нет.

Протокол: SSDP-обнаружение → SOAP AddPortMapping/DeletePortMapping (UPnP IGD).
Сторонних библиотек нет.
"""

import re
import socket
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET


# ============================================================================
# Обнаружение UPnP-роутера
# ============================================================================

def discover(timeout=3.0):
    """Ищет UPnP IGD (роутер с NAT). Возвращает dict с control URL или None."""
    ssdp = ("M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            'MAN: "ssdp:discover"\r\n'
            "MX: 2\r\n"
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n")
    result = None
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(ssdp.encode(), ("239.255.255.250", 1900))
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(65507)
            except socket.timeout:
                break
            text = data.decode("latin-1", "replace")
            m = re.search(r"LOCATION:\s*(\S+)", text, re.I)
            if not m:
                continue
            location = m.group(1)
            ctl = _find_control_url(location)
            if ctl:
                result = {"location": location, "control": ctl, "router": addr[0]}
                break
    except Exception:
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return result


def _find_control_url(location):
    """Разбирает XML-описание устройства, находит WANIPConnection/WANPPPConnection."""
    try:
        with urllib.request.urlopen(location, timeout=4) as resp:
            xml_text = resp.read().decode("utf-8", "replace")
    except Exception:
        return None
    url_base = urllib.parse.urlsplit(location)
    base = "%s://%s" % (url_base.scheme, url_base.netloc)
    try:
        # ищем интересующие service-блоки
        for m in re.finditer(r"<service>(.*?)</service>", xml_text, re.S | re.I):
            block = m.group(1)
            st = re.search(r"<serviceType>(.*?)</serviceType>", block, re.S | re.I)
            cu = re.search(r"<controlURL>(.*?)</controlURL>", block, re.S | re.I)
            if not (st and cu):
                continue
            if "WANIPConnection" in st.group(1) or "WANPPPConnection" in st.group(1):
                path = cu.group(1).strip()
                if path.startswith("/"):
                    path = path[1:]
                return "%s/%s" % (base.rstrip("/"), path)
    except Exception:
        return None
    return None


# ============================================================================
# Добавление / удаление проброса
# ============================================================================

def _soap(control_url, action, service_type, body, timeout=5.0):
    envelope = (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        '<s:Body><u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>'
        % (action, service_type, body, action))
    req = urllib.request.Request(control_url, data=envelope.encode("utf-8"), method="POST")
    req.add_header("Content-Type", 'text/xml; charset="utf-8"')
    req.add_header("SOAPAction", '"%s#%s"' % (service_type, action))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return True, resp.read(2000).decode("utf-8", "replace")
    except Exception as e:
        return False, str(e)[:160]


def add_mapping(port, internal_ip, protocol="TCP", description="HaswellProxy", lease=0):
    """Пробрасывает порт через UPnP. Возвращает (ok, сообщение)."""
    dev = discover()
    if not dev:
        return False, ("UPnP на роутере не отвечает. Пробросьте порт вручную "
                       "(инструкция в окне программы).")
    service_type = "urn:schemas-upnp-org:service:WANIPConnection:1"
    body = (
        "<NewRemoteHost></NewRemoteHost>"
        "<NewExternalPort>%d</NewExternalPort>"
        "<NewProtocol>%s</NewProtocol>"
        "<NewInternalPort>%d</NewInternalPort>"
        "<NewInternalClient>%s</NewInternalClient>"
        "<NewEnabled>1</NewEnabled>"
        "<NewPortMappingDescription>%s</NewPortMappingDescription>"
        "<NewLeaseDuration>%d</NewLeaseDuration>"
        % (port, protocol, port, internal_ip, description, lease))
    ok, msg = _soap(dev["control"], "AddPortMapping", service_type, body)
    if ok:
        return True, "Порт %d проброшен на %s через UPnP (роутер %s)." % (port, internal_ip, dev["router"])
    # пробуем PPP-вариант сервиса (некоторые роутеры)
    service_type2 = "urn:schemas-upnp-org:service:WANPPPConnection:1"
    ok2, msg2 = _soap(dev["control"], "AddPortMapping", service_type2, body)
    if ok2:
        return True, "Порт %d проброшен на %s (PPP-сервис роутера)." % (port, internal_ip)
    return False, "Не удалось: %s" % (msg or msg2)[:200]


def delete_mapping(port, protocol="TCP"):
    dev = discover()
    if not dev:
        return False, "UPnP не найден"
    for svc in ("urn:schemas-upnp-org:service:WANIPConnection:1",
                "urn:schemas-upnp-org:service:WANPPPConnection:1"):
        body = ("<NewRemoteHost></NewRemoteHost>"
                "<NewExternalPort>%d</NewExternalPort>"
                "<NewProtocol>%s</NewProtocol>" % (port, protocol))
        ok, msg = _soap(dev["control"], "DeletePortMapping", svc, body)
        if ok:
            return True, "Проброс порта %d удалён." % port
    return False, "Не удалось удалить"


def manual_instructions(port, lan_ip, protocol="TCP"):
    """Текст для пользователя: что вписать в роутер руками."""
    return (
        "Настройка роутера вручную:\n"
        "  1. Открой браузер, введи адрес роутера (обычно 192.168.0.1 или 192.168.1.1)\n"
        "     — адрес и пароль написаны на наклейке снизу.\n"
        "  2. Найди раздел «NAT», «Port Forwarding» или «Виртуальные серверы».\n"
        "  3. Создай правило:\n"
        "        Имя: HaswellProxy\n"
        "        Внешний порт: %d\n"
        "        Внутренний порт: %d\n"
        "        Протокол: %s\n"
        "        Внутренний адрес: %s (это IP этого компьютера в сети)\n"
        "  4. Сохрани. Проверка: с телефона открой будет доступен адрес\n"
        "     pubcli-IP:порт — если приложение запущено, соединение пройдёт.\n"
        % (port, port, protocol, lan_ip))


def has_upnp():
    return discover(timeout=2.0) is not None


if __name__ == "__main__":
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 10808
    dev = discover()
    print("UPnP-роутер:", dev["router"] if dev else "не найден")
    if dev:
        ok, msg = add_mapping(port, "__AUTO__" if False else socket.gethostbyname(socket.gethostname()))
        print(ok, msg)
    else:
        print(manual_instructions(port, "ВАШ-IP"))
