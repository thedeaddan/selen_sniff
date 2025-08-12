#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Selenium + CDP: сбор доменов сетевых запросов страницы
+ локальный профиль Chrome (user-data-dir)
+ проверка маршрута (Linux) через traceroute на наличие хопа из 10.8.1.0/24.

Примеры:
  DISPLAY=:0 python3 sniff_domains_vpn.py https://example.com --listen-seconds 12
  python3 sniff_domains_vpn.py https://example.com --headless --second-hop-only
  python3 sniff_domains_vpn.py https://example.com --profile-path ./my_profile --profile-name MyProfile

Требования:
  - Linux
  - selenium>=4, Chrome/Chromium + chromedriver
  - пакет traceroute (sudo apt install traceroute)

Замечания:
  - Первый раз авторизуйся без --headless, профиль сохранится в ./chrome_profile.
  - Режим --second-hop-only проверяет только 2-й хоп (быстрее).
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
from collections import Counter
from functools import lru_cache
from ipaddress import ip_address, ip_network
from urllib.parse import urlparse

from selenium import webdriver
from selenium.webdriver.chrome.options import Options

NETWORK_METHODS = {
    "Network.requestWillBeSent",
    "Network.webSocketCreated",
    "Network.webSocketWillSendHandshakeRequest",
    "Network.webTransportCreated",
    "Fetch.requestPaused",
}
SCHEMES = {"http", "https", "ws", "wss"}
os.environ["DISPLAY"] = ":0"


VPN_NET = ip_network("10.8.1.0/24")   # что проверяем в трассировке
HOP_RE = re.compile(r"^\s*(\d+)\s+([0-9.]+)")  # пример строки: " 2  10.8.1.1  2.123 ms"


# ---------------- Selenium часть ----------------

def ensure_dir(p: str) -> str:
    os.makedirs(p, exist_ok=True)
    return os.path.abspath(p)


def setup_driver(*, headless: bool, user_agent: str | None,
                 profile_path: str, profile_name: str) -> webdriver.Chrome:
    chrome_opts = Options()
    profile_path = ensure_dir(profile_path)
    chrome_opts.add_argument(f"--user-data-dir={profile_path}")
    if profile_name:
        chrome_opts.add_argument(f"--profile-directory={profile_name}")
    if headless:
        chrome_opts.add_argument("--headless=new")
    chrome_opts.add_argument("--disable-gpu")
    chrome_opts.add_argument("--disable-dev-shm-usage")
    chrome_opts.add_argument("--no-sandbox")
    chrome_opts.add_argument("--disable-extensions")
    chrome_opts.add_argument("--disable-background-networking")
    chrome_opts.add_argument("--enable-logging")
    if user_agent:
        chrome_opts.add_argument(f"--user-agent={user_agent}")

    chrome_opts.set_capability("goog:loggingPrefs", {"performance": "ALL"})
    chrome_opts.set_capability("goog:chromeOptions", {"perfLoggingPrefs": {"enableNetwork": True}})

    driver = webdriver.Chrome(options=chrome_opts)
    try:
        driver.execute_cdp_cmd("Network.enable", {})
    except Exception:
        pass
    return driver


def extract_url_from_entry(entry: dict) -> str | None:
    try:
        message = json.loads(entry.get("message", "{}")).get("message", {})
        method = message.get("method")
        if method not in NETWORK_METHODS:
            return None
        params = message.get("params", {})
        if method == "Network.requestWillBeSent":
            return params.get("request", {}).get("url")
        if method in ("Network.webSocketCreated", "Network.webSocketWillSendHandshakeRequest"):
            return params.get("url")
        if method == "Fetch.requestPaused":
            return params.get("request", {}).get("url")
    except Exception:
        return None
    return None


def collect_domains(url: str, *, headless: bool, listen_seconds: float,
                    scroll: bool, user_agent: str | None,
                    profile_path: str, profile_name: str) -> Counter:
    driver = setup_driver(
        headless=headless,
        user_agent=user_agent,
        profile_path=profile_path,
        profile_name=profile_name,
    )
    domains = Counter()
    try:
        driver.get(url)
        time.sleep(30)
        t0 = time.time()
        while time.time() - t0 < listen_seconds:
            if scroll:
                driver.execute_script("window.scrollBy(0, Math.floor(window.innerHeight/2));")
            time.sleep(0.3)
            try:
                logs = driver.get_log("performance")
            except Exception:
                logs = []
            for entry in logs:
                u = extract_url_from_entry(entry)
                if not u:
                    continue
                parsed = urlparse(u)
                if parsed.scheme.lower() not in SCHEMES:
                    continue
                host = (parsed.hostname or "").strip().lower()
                if host:
                    domains[host] += 1
        return domains
    finally:
        try:
            driver.quit()
        except Exception:
            pass


# ---------------- Traceroute часть (Linux) ----------------

def ensure_traceroute_available():
    from shutil import which
    if which("traceroute") is None:
        print("Ошибка: утилита 'traceroute' не найдена. Установи: sudo apt install traceroute", file=sys.stderr)
        sys.exit(3)


@lru_cache(maxsize=2048)
def resolve_host(host: str) -> str | None:
    try:
        # IPv4 в приоритете
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        if infos:
            return infos[0][4][0]
    except Exception:
        return None
    return None


def parse_traceroute_ips(output: str) -> list[tuple[int, str]]:
    hops: list[tuple[int, str]] = []
    for line in output.splitlines():
        m = HOP_RE.match(line)
        if not m:
            continue
        hop_no = int(m.group(1))
        ip_str = m.group(2)
        hops.append((hop_no, ip_str))
    return hops


@lru_cache(maxsize=2048)
def traceroute_ips(dst_ip: str, *, max_hops: int = 15, wait: int = 2, nprobes: int = 1) -> list[tuple[int, str]]:
    """
    Возвращает [(hop_no, ip), ...] для traceroute -n.
    Кэшируем по dst_ip, чтобы не гонять повторно для доменов, указывающих на один IP.
    """
    try:
        # -n без DNS, -q 1 одна проба, -w timeout, -m max_hops
        proc = subprocess.run(
            ["traceroute", "-n", "-q", str(nprobes), "-w", str(wait), "-m", str(max_hops), dst_ip],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=max_hops * (wait + 1),
        )
        out = proc.stdout
        if not out and proc.stderr:
            out = proc.stderr
        return parse_traceroute_ips(out)
    except subprocess.TimeoutExpired:
        return []
    except Exception:
        return []


def route_passes_vpn(dst_ip: str, *, second_hop_only: bool = False) -> bool:
    hops = traceroute_ips(dst_ip)
    if not hops:
        return False
    if second_hop_only:
        # ищем hop_no == 2
        for hop_no, ip_str in hops:
            if hop_no == 2:
                try:
                    return ip_address(ip_str) in VPN_NET
                except Exception:
                    return False
        return False
    else:
        # любой хоп из подсети
        for _, ip_str in hops:
            try:
                if ip_address(ip_str) in VPN_NET:
                    return True
            except Exception:
                continue
        return False


# ---------------- CLI ----------------

def main():
    ap = argparse.ArgumentParser(description="Сниффер доменов (Selenium) + проверка маршрута через 10.8.1.0/24 (Linux traceroute).")
    ap.add_argument("url", help="URL сайта (http/https)")
    ap.add_argument("--headless", action="store_true", help="Запуск без окна браузера")
    ap.add_argument("--listen-seconds", type=float, default=10.0, help="Сколько секунд слушать сеть (по умолчанию 10)")
    ap.add_argument("--no-scroll", action="store_true", help="Не скроллить страницу")
    ap.add_argument("--user-agent", type=str, default=None, help="Кастомный User-Agent")
    ap.add_argument("--profile-path", type=str, default="./chrome_profile", help="Папка для user-data-dir (по умолчанию ./chrome_profile)")
    ap.add_argument("--profile-name", type=str, default="Default", help="Имя директории профиля (Default, Profile 1, ...)")
    ap.add_argument("--second-hop-only", action="store_true", help="Проверять только 2-й хоп (быстрее, если VPN всегда на 2-м)")
    ap.add_argument("--max-hops", type=int, default=15, help="Максимум хопов для traceroute (по умолчанию 15)")
    ap.add_argument("--wait", type=int, default=2, help="Таймаут ожидания ответа одного хопа в секундах (по умолчанию 2)")
    args = ap.parse_args()

    if not args.url.startswith(("http://", "https://")):
        print("Ошибка: укажи полный URL с http(s)://", file=sys.stderr)
        sys.exit(2)

    # Предупреждение о занятости профиля
    lock_files = ["SingletonLock", "SingletonCookie", "SingletonSocket"]
    if any(os.path.exists(os.path.join(args.profile_path, f)) for f in lock_files):
        print("⚠️ Похоже, профиль используется другим Chrome. Закрой его или укажи другой --profile-path/--profile-name.", file=sys.stderr)

    ensure_traceroute_available()

    # Переопределим параметры traceroute кэш-функции (через замыкание не трогаем — просто monkey patch)
    global traceroute_ips
    base_traceroute_ips = traceroute_ips
    def traceroute_ips_with_args(dst_ip: str) -> list[tuple[int, str]]:
        return base_traceroute_ips(dst_ip, max_hops=args.max_hops, wait=args.wait, nprobes=1)
    traceroute_ips = lru_cache(maxsize=2048)(traceroute_ips_with_args)  # добавить кэш поверх

    # 1) Сбор доменов
    domains = collect_domains(
        url=args.url,
        headless=args.headless,
        listen_seconds=args.listen_seconds,
        scroll=not args.no_scroll,
        user_agent=args.user_agent,
        profile_path=args.profile_path,
        profile_name=args.profile_name,
    )

    if not domains:
        print("Запросов не зафиксировано. Возможно, страница статична или ресурсы не успели догрузиться.")
        sys.exit(0)

    # 2) Резолв доменов -> IP (кэшируется)
    unique_hosts = list(domains.keys())
    host_ip = {}
    for h in unique_hosts:
        ip = resolve_host(h)
        host_ip[h] = ip

    # 3) Traceroute и проверка VPN-подсети
    results = []
    for h in unique_hosts:
        ip = host_ip[h]
        mark = "❌"
        via = "-"
        if ip:
            ok = route_passes_vpn(ip, second_hop_only=args.second-hop-only if hasattr(args, "second-hop-only") else False)
        else:
            ok = False
        if ip:
            via = ip
        if ok:
            mark = "✅"
        results.append((h, domains[h], via, mark))

    # 4) Вывод
    total = sum(domains.values())
    print(f"\nИтого доменов: {len(domains)} (всего запросов: {total})")
    print("-" * 80)
    print(f"{'Домен':<42} {'Запросы':>8}  {'IP':<15}  {'VPN 10.8.1.0/24':<12}")
    print("-" * 80)
    for h, cnt, ip, mark in sorted(results, key=lambda x: (-x[1], x[0])):
        print(f"{h:<42} {cnt:>8}  {ip or '-':<15}  {mark}")
    print("-" * 80)
    print("Легенда: ✅ — маршрут содержит хоп из 10.8.1.0/24; ❌ — не содержит (или трассировка не удалась).")


if __name__ == "__main__":
    main()
