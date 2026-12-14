#!/usr/bin/env bash
# Поднимает/обновляет все сервисы. Безопасно запускать сколько угодно раз.
set -euo pipefail
APP_DIR=/opt/sentinel
cd "$APP_DIR"

# Команды для консоли
install -m 755 bin/* /usr/local/bin/

# Сенсор (ловушка)
docker compose -f sensor/docker-compose.yml --env-file .env up -d --remove-orphans

# Сюда потом добавятся brain/ и web/

# Обновляем юниты автообновления, если поменялись
if ! cmp -s systemd/sentinel-update.timer /etc/systemd/system/sentinel-update.timer 2>/dev/null \
   || ! cmp -s systemd/sentinel-update.service /etc/systemd/system/sentinel-update.service 2>/dev/null; then
  cp systemd/sentinel-update.{service,timer} /etc/systemd/system/
  systemctl daemon-reload
fi

echo "deploy ok: $(git rev-parse --short HEAD)"
