
# sniff-domains-vpn (Selenium + traceroute, Linux)

Инструмент, который:
1) Открывает сайт через **Selenium + Chrome DevTools** и собирает **домены всех сетевых запросов** (HTTP/HTTPS/WS/WSS).
2) Для каждого домена делает **traceroute** и проверяет, проходит ли маршрут через подсеть **10.8.1.0/24** (по умолчанию).  
   Если да — ставит ✅, иначе — ❌. Можно ускориться, проверяя только **2-й хоп**.

## Возможности
- Сохранение локального профиля Chrome (`--user-data-dir`), чтобы **сохранялись куки/авторизация**.
- Headless режим.
- Кэширование DNS и результатов traceroute.
- Проверка любого количества доменов с итоговой сводкой.

## Требования
- **Linux**
- Python **3.8+**
- Google **Chrome/Chromium** и **chromedriver** той же версии в `PATH`
- Пакет `traceroute` в системе

Установка системных пакетов (Ubuntu/Debian):
```bash
sudo apt update
sudo apt install -y traceroute
# Chrome/Chromium и chromedriver поставьте согласно вашей системе/репозиторию.
````

## Установка (Python)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Быстрый старт

Первый запуск лучше сделать **без** `--headless`, чтобы авторизоваться на нужных сайтах. Профиль сохранится в `./chrome_profile`.

```bash
# С окном браузера (для авторизации)
python3 sniff_domains_vpn.py https://example.com --listen-seconds 12

# Повторные запуски в headless:
python3 sniff_domains_vpn.py https://example.com --headless --listen-seconds 12
```

Если у тебя X-сервер на `:0`, можно явно указать:

```bash
DISPLAY=:0 python3 sniff_domains_vpn.py https://example.com
```

На сервере без графики — просто используй `--headless` (или подними Xvfb).

## Параметры

```
positional arguments:
  url                       URL сайта (http/https)

options:
  --headless                Запуск без окна браузера
  --listen-seconds N        Сколько секунд слушать сеть (по умолчанию 10)
  --no-scroll               Не скроллить страницу (по умолчанию скроллим немного для ленивых ресурсов)
  --user-agent UA           Кастомный User-Agent
  --profile-path PATH       Папка для user-data-dir (по умолчанию ./chrome_profile)
  --profile-name NAME       Имя директории профиля внутри user-data-dir (Default, Profile 1, MyProfile)
  --second-hop-only         Проверять только 2-й хоп (быстрее, если VPN всегда на 2-м)
  --max-hops N              Максимум хопов для traceroute (по умолчанию 15)
  --wait SEC                Таймаут ответа одного хопа для traceroute (по умолчанию 2)
```

## Примеры

```bash
# Собрать домены, проверить маршрут целиком
python3 sniff_domains_vpn.py https://example.com --listen-seconds 15

# То же, но headless и только 2-й хоп
python3 sniff_domains_vpn.py https://example.com --headless --second-hop-only

# Свой профиль в отдельной папке
python3 sniff_domains_vpn.py https://example.com --profile-path ./my_profile --profile-name MyProfile
```

## Вывод

Пример шапки итоговой таблицы:

```
Итого доменов: 7 (всего запросов: 53)
--------------------------------------------------------------------------------
Домен                                        Запросы         IP              VPN 10.8.1.0/24
--------------------------------------------------------------------------------
api.example.com                                    21  93.184.216.34   ✅
static.cdn.example.net                             14  203.0.113.5     ❌
...
--------------------------------------------------------------------------------
Легенда: ✅ — маршрут содержит хоп из 10.8.1.0/24; ❌ — не содержит (или трассировка не удалась).
```

## Частые вопросы / нюансы

* **“profile in use”** — не запускай обычный Chrome с тем же профилем, используй отдельную папку `--profile-path`. Так же если запускается через SSH, пропиши в env ID дисплея.
* **Не ловятся запросы** — увеличь `--listen-seconds`, убери `--no-scroll`, проверь, что страница реально делает запросы.
* **chromedriver** — версия должна совпадать с Chrome/Chromium. Проверь `chromedriver --version` и `google-chrome --version`.
* **Сеть 10.8.1.0/24** — захардкожена в скрипте константой `VPN_NET`. Можно поменять на свою.
* **DNS/Traceroute кэшируются** — если меняешь маршрут “на лету”, перезапусти процесс, чтобы сбросить кэш.

