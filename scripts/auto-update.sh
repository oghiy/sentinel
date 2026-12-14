#!/usr/bin/env bash
# Запускается таймером каждые 5 минут: если в GitHub что-то новое — подтягивает и деплоит.
set -euo pipefail
APP_DIR=/opt/sentinel
cd "$APP_DIR"

git fetch -q origin main
if [[ "$(git rev-parse HEAD)" != "$(git rev-parse origin/main)" ]]; then
  OLD=$(git rev-parse --short HEAD)
  git reset -q --hard origin/main
  echo "update $OLD -> $(git rev-parse --short HEAD)"
  bash scripts/deploy.sh
fi
