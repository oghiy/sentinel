#!/usr/bin/env bash
# =============================================================================
#  SENTINEL — установка на свежий droplet (Ubuntu 22.04 / 24.04)
#
#    curl -fsSL https://raw.githubusercontent.com/oghiy/sentinel/main/install.sh | bash
#
#  Можно запускать повторно — ничего не сломает.
# =============================================================================
set -euo pipefail

REPO_URL="https://github.com/oghiy/sentinel.git"
APP_DIR=/opt/sentinel
REAL_SSH_PORT="${REAL_SSH_PORT:-22222}"
HP_HOSTNAME="${HP_HOSTNAME:-srv-db-prod-01}"   # имя "сервера", которое видят боты

c() { printf '\n\033[1;36m[%s]\033[0m %s\n' "$1" "$2"; }
[[ $EUID -eq 0 ]] || { echo "Запусти от root"; exit 1; }

# -----------------------------------------------------------------------------
c "1/7" "Обновление системы и пакеты"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef upgrade -y
apt-get install -y curl git jq ufw unattended-upgrades ca-certificates

# -----------------------------------------------------------------------------
c "2/7" "Docker"
command -v docker >/dev/null 2>&1 || curl -fsSL https://get.docker.com | sh
systemctl enable --now docker

# -----------------------------------------------------------------------------
c "3/7" "Настоящий SSH → порт $REAL_SSH_PORT"
sed -i "s/^#\?Port .*/Port $REAL_SSH_PORT/" /etc/ssh/sshd_config
grep -q "^Port $REAL_SSH_PORT" /etc/ssh/sshd_config || sed -i "1i Port $REAL_SSH_PORT" /etc/ssh/sshd_config
sed -i '/^Port /d' /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true

# Вход по паролю отключаем, только если уже есть SSH-ключ (чтобы не запереть тебя)
if [[ -s /root/.ssh/authorized_keys ]]; then
  printf 'PasswordAuthentication no\nPermitRootLogin prohibit-password\n' > /etc/ssh/sshd_config.d/00-hardening.conf
fi
mkdir -p /run/sshd && chmod 755 /run/sshd   # нужна для проверки конфига, когда sshd остановлен
sshd -t || { echo "Ошибка в конфиге SSH, останавливаюсь"; exit 1; }

if systemctl cat ssh.socket >/dev/null 2>&1; then
  # Ubuntu 22.10+/24.04: SSH запускается через systemd-сокет — меняем порт у сокета
  systemctl unmask ssh.socket 2>/dev/null || true
  mkdir -p /etc/systemd/system/ssh.socket.d
  printf '[Socket]\nListenStream=\nListenStream=%s\n' "$REAL_SSH_PORT" > /etc/systemd/system/ssh.socket.d/zz-port.conf
  systemctl daemon-reload
  systemctl stop ssh.service || true          # текущие сессии не обрываются
  systemctl enable ssh.socket
  systemctl restart ssh.socket
else
  systemctl restart ssh.service
fi
sleep 2

# Если на :22 остался старый sshd — гасим его (только sshd, ничего другого)
for pid in $(ss -tlnpH 'sport = :22' 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
  [[ "$(cat /proc/"$pid"/comm 2>/dev/null)" == sshd ]] && kill "$pid" || true
done
sleep 1

ss -tln | grep -q ":$REAL_SSH_PORT " || { echo "!!! SSH не слушает $REAL_SSH_PORT — НЕ закрывай консоль, напиши мне"; exit 1; }
if ss -tlnH 'sport = :22' | grep -q .; then
  echo "!!! Порт 22 занят:"; ss -tlnp 'sport = :22'; exit 1
fi

# -----------------------------------------------------------------------------
c "4/7" "Файрвол"
ufw default deny incoming
ufw default allow outgoing
ufw allow "$REAL_SSH_PORT"/tcp comment 'real ssh'
ufw allow 22/tcp comment 'honeypot ssh'
ufw allow 23/tcp comment 'honeypot telnet'
ufw --force enable

# -----------------------------------------------------------------------------
c "5/7" "Код проекта → $APP_DIR"
if [[ -d $APP_DIR/.git ]]; then
  git -C "$APP_DIR" fetch -q origin main && git -C "$APP_DIR" reset -q --hard origin/main
else
  git clone -q "$REPO_URL" "$APP_DIR"
fi
# Локальные настройки и секреты — только на сервере, в git не попадают
[[ -f $APP_DIR/.env ]] || echo "HP_HOSTNAME=$HP_HOSTNAME" > "$APP_DIR/.env"
chmod 600 "$APP_DIR/.env"

# -----------------------------------------------------------------------------
c "6/7" "Запуск сервисов"
bash "$APP_DIR/scripts/deploy.sh"

# -----------------------------------------------------------------------------
c "7/7" "Автообновление из GitHub (каждые 5 минут)"
cp "$APP_DIR"/systemd/sentinel-update.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now sentinel-update.timer

# -----------------------------------------------------------------------------
IP=$(curl -s4 --max-time 5 ifconfig.me || echo "<IP>")
cat <<EOF

=============================================================
 ✅ SENTINEL запущен.

 Настоящий SSH теперь:   ssh -p $REAL_SSH_PORT root@$IP
 Порт 22 — ловушка, туда больше не ходи.

 Команды:
     sentinel-info — ссылка на интерфейс и секретная фраза
     sentinel-set  — вставить ключи (ИИ, Telegram и т.д.)
     hp-live       — атаки в реальном времени (в консоли)
     hp-stats      — сводка: IP, пароли, команды, малварь

 Обновления из GitHub подтягиваются сами каждые 5 минут.
 Первые боты обычно приходят через 5–30 минут.
=============================================================
EOF
