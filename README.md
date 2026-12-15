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
| `docker-compose.yml` | Все сервисы: `cowrie` (SSH/Telnet), `decoy` (остальные приманки), `brain` (мозг + интерфейс) |
| `decoy/` | Приманки: веб-админка (80/8080), Docker API (2375), Elasticsearch (9200), Redis, MySQL, RDP, VNC, Postgres, MSSQL |
| `brain/` | Сессии, кампании (кластеризация), детектор аномалий, досье по IP, лаборатория малвари, ИИ-аналитик, Telegram |
| `web/` | Интерфейс: вход, 3D-глобус, лента, сессии с replay, кампании, малварь, разведсводка |
| `bin/` | Консольные команды: `sentinel-info`, `sentinel-set`, `hp-live`, `hp-stats` |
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
- Интерфейс: `http://IP:8443`

## Полезное

```bash
sentinel-info                             # ссылка на интерфейс + секретная фраза
hp-live                                   # атаки вживую
hp-stats                                  # сводка
journalctl -u sentinel-update -n 20       # лог автообновлений
bash /opt/sentinel/scripts/deploy.sh      # передеплоить вручную
```

## Ключи (необязательные, фичи включаются сами)

Проще всего: в интерфейсе кнопка **⚙ SETTINGS**. Или из консоли:

```bash
sentinel-set ANTHROPIC_API_KEY sk-ant-...      # ИИ-аналитик и ежедневная сводка
sentinel-set TELEGRAM_BOT_TOKEN 123456:ABC...  # алерты в Telegram
sentinel-set TELEGRAM_CHAT_ID 123456789
sentinel-set VT_KEY ...                        # VirusTotal для малвари
sentinel-set ABUSECH_KEY ...                   # MalwareBazaar
sentinel-set ABUSEIPDB_KEY ...                 # репутация IP
sentinel-set                                   # показать, что уже задано
```

Без ключей работают: досье (Shodan InternetDB, GreyNoise, ASN), replay, кампании, аномалии, статический разбор малвари.

## Доступ к консоли сервера

Веб-консоль DigitalOcean стучится на порт 22, а там теперь ловушка, поэтому она не пускает. Варианты:
- **Recovery Console**: в панели DO → droplet → Access → Reset root password, затем Launch Recovery Console (логин `root` + пароль из письма).
- SSH с компьютера, где есть ключ: `ssh -p 22222 root@IP`.
