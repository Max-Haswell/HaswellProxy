#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
share_card.py — «Параметры для телефона»: готовое сообщение со ссылками и
пошаговой инструкцией для Telegram и WhatsApp.

Ничего не знает про сеть — все данные приходят снаружи (IP, порты, логин).
"""

# Адрес берётся автоматически при запуске программы (вкладка «Общий прокси»).
# Значение по умолчанию пустое: подставлять чужой IP нельзя.
PUBLIC_IP_DEFAULT = ""


def _where(public_ip, lan_ip):
    """
    Возвращает список (подпись, адрес) — сначала домашний адрес, потом внешний.
    Домашний всегда полезнее: работает без роутера и проброса портов.
    """
    places = []
    if lan_ip:
        places.append(("дома, в той же Wi-Fi", lan_ip))
    if public_ip and public_ip != lan_ip:
        places.append(("вне дома (через интернет)", public_ip))
    return places


def message(public_ip, socks_port, http_port, login="", password="", lan_ip="",
            country=""):
    """Текст сообщения для телефона: что куда вписать и как проверить."""
    public_ip = (public_ip or "").strip()
    places = _where(public_ip, lan_ip)

    lines = ["ПОДКЛЮЧЕНИЕ К ПРОКСИ HaswellProxy", ""]
    if not places:
        lines += ["Внешний IP ещё не определён. Откройте HaswellProxy и нажмите",
                  "«Определить» на вкладке «Общий прокси».", ""]

    # ---------------- Telegram ----------------
    lines += ["1) TELEGRAM — SOCKS5", ""]
    if places:
        label, addr = places[0]
        lines += ["   %s:" % (label[0].upper() + label[1:]),
                  "     сервер: %s" % addr,
                  "     порт:   %d" % socks_port,
                  "     тип:    SOCKS5"]
        if login:
            lines += ["     логин:  %s" % login, "     пароль: %s" % password]
        lines += ["   Настройки → Данные и память → Прокси → Добавить прокси → SOCKS5.", ""]
        if len(places) > 1:
            label2, addr2 = places[1]
            lines += ["   %s: %s : %d (нужен проброс порта на роутере)"
                      % (label2[0].upper() + label2[1:], addr2, socks_port), ""]
        lines += ["   Нажать с телефона — откроется Telegram с готовым прокси:",
                  "   %s" % tg_link(places[0][1], socks_port, login, password), ""]
    else:
        lines += ["   сервер задаётся на вкладке «Общий прокси»", ""]

    # ---------------- WhatsApp ----------------
    lines += ["2) WHATSAPP — HTTP-прокси", ""]
    lines += ["   У WhatsApp своей настройки прокси нет. Нужна обёртка:",
              "   Every Proxy (F-Droid), Postern, NetGuard (premium) или системный",
              "   прокси Android «Частная DNS/прокси» в разработческих настройках.", ""]
    if places:
        label, addr = places[0]
        lines += ["   %s:" % (label[0].upper() + label[1:]),
                  "     прокси HTTP: %s : %d" % (addr, http_port),
                  "     тип:         HTTP / HTTPS (CONNECT)"]
        if login:
            lines += ["     логин: %s   пароль: %s" % (login, password)]
        lines += ["", "   Ссылка для Telegram-клиента (если нужен HTTP-прокси):",
                  "   %s" % http_link(places[0][1], http_port, login, password), ""]

    # ---------------- проверка ----------------
    lines += ["3) ПРОВЕРКА", "",
              "   Откройте в браузере телефона https://2ip.ru — внизу видно IP.",
              "   Он должен быть IP сервера Amnezia, а не домашний%s."
              % (" (%s)" % public_ip if public_ip else ""),
              "",
              "   Трафик идёт: телефон → этот компьютер → сервер Amnezia → интернет.",
              "   Прямого выхода нет: без живого сервера Amnezia прокси не запустится.",
              "",
              "   Вне дома нужен внешний IP%s и проброс портов %d и %d на роутере"
              % (" " + public_ip if public_ip else "", socks_port, http_port),
              "   (кнопка «Открыть порты на роутере» делает это через UPnP сама)."]
    if country:
        lines += ["", "   Внешний IP %s (%s) определён автоматически." % (public_ip, country)]
    return "\n".join(lines)


def tg_link(public_ip, socks_port, login="", password=""):
    link = "tg://socks?server=%s&port=%d" % (public_ip, socks_port)
    if login:
        link += "&user=%s&pass=%s" % (login, password)
    return link


def http_link(public_ip, http_port, login="", password=""):
    link = "tg://http?server=%s&port=%d" % (public_ip, http_port)
    if login:
        link += "&user=%s&pass=%s" % (login, password)
    return link
