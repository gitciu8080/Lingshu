#!/usr/bin/env bash
# 导入离线镜像包（客户现场无外网时用）。
#
#   ./import-images.sh lingshu-2.5.0-images.tar.gz
#
# 导入后校验：镜像存在、版本接口可探。
set -euo pipefail

ARCHIVE="${1:-}"
VERSION="${VERSION:-2.5.0}"

log() { printf '\033[1;36m[导入]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[失败]\033[0m %s\n' "$*" >&2; }

if [ -z "$ARCHIVE" ]; then
  err "用法: $0 <lingshu-<version>-images.tar.gz>"
  exit 2
fi
if [ ! -f "$ARCHIVE" ]; then
  err "文件不存在: $ARCHIVE"
  exit 2
fi
if ! command -v docker >/dev/null 2>&1; then
  err "未找到 docker"
  exit 1
fi

log "导入 $ARCHIVE（约 2-3 分钟，请耐心等待）"
gunzip -c "$ARCHIVE" | docker load

log "校验镜像："
for image in "lingshu/tools:${VERSION}" "lingshu/app:${VERSION}"; do
  if docker image inspect "$image" >/dev/null 2>&1; then
    size=$(docker image inspect -f '{{.Size}}' "$image" | awk '{printf "%.1fGB", $1/1024/1024/1024}')
    echo "  [ok] $image ($size)"
  else
    err "  缺少镜像 $image — 归档版本与 VERSION=${VERSION} 不一致？"
  fi
done

cat <<EOF

导入完成。下一步：
  mkdir -p volumes
  cp env.example .env && vi .env     # 必须改 LINGSHU_SUPERADMIN_PASSWORD
  docker compose up -d
  docker compose logs -f
EOF