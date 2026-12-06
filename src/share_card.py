#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
share_card.py — «Параметры для быстрого подключения» телефона к общему прокси.

Формирует готовое сообщение (можно отправить себе в Telegram/WhatsApp),
QR-код, ссылку tg://socks и инструкцию. Без внешних библиотек.
"""

# Значение по умолчанию — статический IP пользователя.
PUBLIC_IP_DEFAULT = "82.162.60.67"


def message(public_ip, socks_port, http_port, login="", password="", lan_ip=""):
    """Текст сообщения для телефона."""
    lines = []
    lines.append("ПОДКЛЮЧЕНИЕ К ПРОКСИ HaswellProxy")
    lines.append("")
    lines.append("Вариант A — Telegram (SOCKS5):")
    lines.append("  Сервер:  %s" % public_ip)
    lines.append("  Порт:    %d" % socks_port)
    lines.append("  Тип:     SOCKS5")
    if login:
        lines.append("  Логин:   %s" % login)
        lines.append("  Пароль:  %s" % password)
    lines.append("  Ссылка (нажать с телефона):")
    link = "tg://socks?server=%s&port=%d" % (public_ip, socks_port)
    if login:
        link += "&user=%s&pass=%s" % (login, password)
    lines.append("  %s" % link)
    lines.append("")
    lines.append("Вариант B — WhatsApp через прокси телефона (HTTP):")
    lines.append("  Сервер:  %s" % public_ip)
    lines.append("  Порт:    %d" % http_port)
    lines.append("  Тип:     HTTP / HTTPS (CONNECT)")
    if login:
        lines.append("  Логин:   %s   Пароль: %s" % (login, password))
    lines.append("")
    if lan_ip:
        lines.append("Дома, в той же Wi-Fi — без роутера вообще:")
        lines.append("  SOCKS5  %s:%d    HTTP  %s:%d" % (lan_ip, socks_port, lan_ip, http_port))
        lines.append("")
    lines.append("Вне дома нужен проброс портов %d и %d на роутере" % (socks_port, http_port))
    lines.append("на этот компьютер (программа умеет через UPnP — одна кнопка).")
    lines.append("")
    lines.append("Проверка: открой в браузере телефона https://2ip.ru — должен показать")
    lines.append("IP сервера Amnezia, а не домашний %s." % public_ip)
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
