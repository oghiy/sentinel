# SENTINEL

Личная система наблюдения за атаками: ловушка (honeypot) на сервере, карта атак в реальном времени и ИИ-анализ того, что делают боты.

## Установка (на свежем Ubuntu 24.04 droplet, в консоли от root)

```bash
curl -fsSL https://raw.githubusercontent.com/oghiy/sentinel/main/install.sh | bash
```

После установки сервер сам проверяет этот репозиторий каждые 5 минут и подтягивает обновления.

## Структура

| Папка | Что там |
|---|---|
| `sensor/` | Ловушка Cowrie: фейковый SSH (порт 22) и Telnet (порт 23) |
| `brain/` | Сбор событий, GeoIP, обогащение, ML *(скоро)* |
| `web/` | Интерфейс: глобус, атаки, секретный вход *(скоро)* |
| `bin/` | Консольные команды: `hp-live`, `hp-stats` |
| `scripts/` | `deploy.sh` поднимает всё, `auto-update.sh` подтягивает из GitHub |
| `systemd/` | Таймер автообновления |

## На сервере

- Код: `/opt/sentinel`
- Секреты и настройки: `/opt/sentinel/.env` (только на сервере, в git не попадает)
- Данные ловушки: `/var/lib/docker/volumes/sentinel_cowrie-var/_data/`
  - `log/cowrie/cowrie.json*`: все события
  - `lib/cowrie/downloads/`: файлы, которые качали боты. **Никогда не запускать.**
  - `lib/cowrie/tty/`: записи сессий
- Настоящий SSH: порт `22222`

## Полезное

```bash
hp-live                                   # атаки вживую
hp-stats                                  # сводка
journalctl -u sentinel-update -n 20       # лог автообновлений
bash /opt/sentinel/scripts/deploy.sh      # передеплоить вручную
```
