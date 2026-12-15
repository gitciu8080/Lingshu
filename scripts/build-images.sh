#!/usr/bin/env bash
# 构建灵枢镜像组（工具厚层 + 应用薄层 + AntSword MCP），并自动打包离线 tar。
#
#   ./scripts/build-images.sh                  # 常规构建（复用缓存）+ 自动打包
#   ./scripts/build-images.sh --rebuild-tools  # 强制重建工具层
#   ./scripts/build-images.sh --rebuild-antsword # 强制重建 AntSword 镜像
#   ./scripts/build-images.sh --no-cache       # 全部全量重建
#   ./scripts/build-images.sh --skip-antsword  # 不构建 AntSword（只要核心）
#   ./scripts/build-images.sh --skip-package   # 只构建，不打包 tar
#   VERSION=2.6.0 ./scripts/build-images.sh    # 指定版本标签
#
# 国内网络（默认走国内源，可覆盖）：
#   NPM_REGISTRY=https://registry.npmjs.org ./scripts/build-images.sh
#   PIP_INDEX_URL=https://pypi.org/simple   ./scripts/build-images.sh
#
# 工具层很大（约 7GB），重建需要 40-90 分钟；应用层通常 15-25 分钟。
# 产物：dist/lingshu-<ver>-images.tar.gz（可直接拷到别的机器 docker load）
#
# IDA Pro 不随镜像分发（商业授权）：客户把宿主安装目录挂进容器即可，
# 见 docker-compose.yml 的 IDA_HOST_DIR 变量与 docker/README.md。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
cd "$ROOT"

VERSION="${VERSION:-2.5.0}"
TOOLS_IMAGE="lingshu/tools:${VERSION}"
APP_IMAGE="lingshu/app:${VERSION}"
REBUILD_TOOLS=0
REBUILD_ANTSWORD=0
NO_CACHE=""
SKIP_PACKAGE="${SKIP_PACKAGE:-0}"
SKIP_ANTSWORD="${SKIP_ANTSWORD:-0}"
NPM_REGISTRY="${NPM_REGISTRY:-}"
PIP_INDEX_URL="${PIP_INDEX_URL:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --rebuild-tools) REBUILD_TOOLS=1 ;;
    --rebuild-antsword) REBUILD_ANTSWORD=1 ;;
    --no-cache) NO_CACHE="--no-cache"; REBUILD_TOOLS=1; REBUILD_ANTSWORD=1 ;;
    --skip-package) SKIP_PACKAGE=1 ;;
    --skip-antsword) SKIP_ANTSWORD=1 ;;
    -h|--help)
      sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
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
  ${NPM_REGISTRY:+--build-arg "NPM_REGISTRY=${NPM_REGISTRY}"} \
  ${PIP_INDEX_URL:+--build-arg "PIP_INDEX_URL=${PIP_INDEX_URL}"} \
  -t "$APP_IMAGE" \
  -t "lingshu/app:latest" \
  .

# ── 3. AntSword MCP 独立镜像（可选，默认构建）──────────────────
# Electron 应用与其图形库依赖很重（约 500MB 镜像），拆成独立容器后
# 主应用镜像保持精简；两者只通过 http://antsword:30080/sse 通信。
ANTSWORD_IMAGE="lingshu/antsword:${VERSION}"
if [ "$SKIP_ANTSWORD" -eq 1 ]; then
  log "跳过 AntSword 镜像（--skip-antsword）"
elif [ "$REBUILD_ANTSWORD" -eq 1 ] || ! docker image inspect "$ANTSWORD_IMAGE" >/dev/null 2>&1; then
  if [ -d Tools/AntSword-Loader-v4.0.3-linux-x64 ] && [ -d Tools/antSword-2.1.16 ]; then
    log "构建 AntSword MCP 镜像 $ANTSWORD_IMAGE"
    # 专用 ignore：Dockerfile.antsword.dockerignore 只放行 Tools/AntSword-*，
    # 构建上下文从整仓 ~100MB 降到 ~304MB（AntSword 本体）。
    docker build ${NO_CACHE} \
      -f Dockerfile.antsword \
      -t "$ANTSWORD_IMAGE" \
      -t "lingshu/antsword:latest" \
      . || log "AntSword 镜像构建失败（不影响主功能，可用 --skip-antsword 跳过）"
  else
    log "跳过 AntSword 镜像：未找到 Tools/AntSword-* 目录"
  fi
else
  log "AntSword 镜像已存在，跳过：$ANTSWORD_IMAGE"
fi

log "完成。镜像清单："
docker images --format '  {{.Repository}}:{{.Tag}}  {{.Size}}' | grep '^  lingshu/' || true

# ── 3. 自动打包离线 tar（--package 或默认开启）──────────────
# 需求：构建完直接得到可搬移的镜像包，换台机器 docker load 即可用。
if [ "${SKIP_PACKAGE:-0}" -eq 1 ]; then
  cat <<EOF

已跳过打包（SKIP_PACKAGE=1）。需要时手动执行：
  ./scripts/export-images.sh
EOF
  exit 0
fi

log "打包离线镜像（约 2-3 分钟，压缩后 2-3GB）"
"$SCRIPT_DIR/export-images.sh"

cat <<EOF

下一步：
  docker compose up -d          # 本机启动（首次会创建 ./volumes/*）
  docker compose logs -f        # 看日志
  curl http://127.0.0.1:8080/api/version   # 健康检查

换机器部署（无需重新构建）：
  把 dist/lingshu-${VERSION}-images.tar.gz 拷过去，然后：
    ./import-images.sh lingshu-${VERSION}-images.tar.gz
    cp env.example .env && vi .env
    docker compose up -d
EOF