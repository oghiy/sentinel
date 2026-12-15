#!/usr/bin/env bash
# Поднимает/обновляет все сервисы. Безопасно запускать сколько угодно раз.
set -euo pipefail
APP_DIR=/opt/sentinel
cd "$APP_DIR"
touch .env && chmod 600 .env

# Секреты генерируются один раз и живут только в .env на сервере
if ! grep -q '^SENTINEL_PASSPHRASE=' .env; then
  echo "SENTINEL_PASSPHRASE=TRINITY-$(openssl rand -hex 3 | tr a-f A-F)-$(openssl rand -hex 3 | tr a-f A-F)" >> .env
fi
grep -q '^SENTINEL_SECRET=' .env || echo "SENTINEL_SECRET=$(openssl rand -hex 32)" >> .env

# Своп 1 ГБ — страховка от нехватки памяти на маленьком сервере
if ! swapon --show | grep -q . && [[ ! -f /swapfile ]]; then
  fallocate -l 1G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

# Консольные команды
install -m 755 bin/* /usr/local/bin/

# Порт интерфейса
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw status | grep -q '^8443/tcp' || ufw allow 8443/tcp comment 'sentinel web' >/dev/null
fi

# Ловушка + мозг + интерфейс
docker compose --env-file .env up -d --build --remove-orphans
docker image prune -f >/dev/null 2>&1 || true

# Юниты автообновления — обновляем, если поменялись
if ! cmp -s systemd/sentinel-update.timer /etc/systemd/system/sentinel-update.timer 2>/dev/null \
   || ! cmp -s systemd/sentinel-update.service /etc/systemd/system/sentinel-update.service 2>/dev/null; then
  cp systemd/sentinel-update.{service,timer} /etc/systemd/system/
  systemctl daemon-reload
fi

echo "deploy ok: $(git rev-parse --short HEAD)"
