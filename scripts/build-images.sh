#!/usr/bin/env bash
# 构建灵枢双镜像（工具厚层 + 应用薄层）。
#
#   ./scripts/build-images.sh                 # 常规构建（复用缓存）
#   ./scripts/build-images.sh --rebuild-tools # 强制重建工具层（装新工具时用）
#   ./scripts/build-images.sh --no-cache      # 两层全量重建
#   VERSION=2.6.0 ./scripts/build-images.sh   # 指定版本标签
#
# 工具层很大（约 5GB），重建需要十几分钟到半小时；应用层通常 1-2 分钟。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
cd "$ROOT"

VERSION="${VERSION:-2.5.0}"
TOOLS_IMAGE="lingshu/tools:${VERSION}"
APP_IMAGE="lingshu/app:${VERSION}"
REBUILD_TOOLS=0
NO_CACHE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --rebuild-tools) REBUILD_TOOLS=1 ;;
    --no-cache) NO_CACHE="--no-cache"; REBUILD_TOOLS=1 ;;
    -h|--help)
      sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
  shift
done

if ! command -v docker >/dev/null 2>&1; then
  echo "错误：未找到 docker。请先安装 Docker Engine（WSL2 内同样适用）。" >&2
  exit 1
fi

log() { printf '\033[1;36m[构建]\033[0m %s\n' "$*"; }

# ── 1. 工具层 ───────────────────────────────────────────────
if [ "$REBUILD_TOOLS" -eq 1 ] || ! docker image inspect "$TOOLS_IMAGE" >/dev/null 2>&1; then
  log "构建工具层 $TOOLS_IMAGE（apt 装安全工具，耗时较长）"
  docker build ${NO_CACHE} -f Dockerfile.tools -t "$TOOLS_IMAGE" .
  log "工具层完成：$(docker image inspect -f '{{.Size}}' "$TOOLS_IMAGE" | awk '{printf "%.1fGB", $1/1024/1024/1024}')"
else
  log "工具层已存在，跳过：$TOOLS_IMAGE（加 --rebuild-tools 强制重建）"
fi

# ── 2. 应用层 ───────────────────────────────────────────────
log "构建应用层 $APP_IMAGE"
docker build ${NO_CACHE} \
  --build-arg "TOOLS_TAG=${VERSION}" \
  -t "$APP_IMAGE" \
  -t "lingshu/app:latest" \
  .

log "完成。镜像清单："
docker images --format '  {{.Repository}}:{{.Tag}}  {{.Size}}' | grep '^  lingshu/' || true
cat <<EOF

下一步：
  docker compose up -d          # 启动（首次会创建 ./volumes/*）
  docker compose logs -f        # 看日志
  curl http://127.0.0.1:8080/api/version   # 健康检查

交付客户：./scripts/export-images.sh   # 打包成离线 tar.gz
EOF