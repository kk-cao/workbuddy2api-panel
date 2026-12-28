#!/usr/bin/env bash
# 只执行 OAuth 登录和本地保存。可传 --site=cn|intl|workbuddy 或 --realm=cn|global。
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"

if [[ ! -x ./login ]]; then
    go build -o ./login ./cmd/login
fi

echo "请在浏览器中打开以下链接完成登录："
./login url "$@"
read -rp "确认已完成本次登录并保存到 ./auths？[y/N] " answer
if [[ "$answer" != y && "$answer" != Y ]]; then
    echo "已取消保存。"
    exit 1
fi
exec ./login poll-save "$@"
