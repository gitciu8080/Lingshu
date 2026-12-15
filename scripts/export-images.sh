#!/usr/bin/env bash
# 导出镜像为离线交付包（客户现场无外网时用）。
#
#   ./scripts/export-images.sh                  # 默认 VERSION=2.5.0
#   VERSION=2.6.0 ./scripts/export-images.sh
#   OUT_DIR=/mnt/usb ./scripts/export-images.sh
#
# 产物：lingshu-<version>-images.tar.gz（约 2-3GB，含 tools + app 两个镜像）
# 客户现场：./scripts/import-images.sh lingshu-2.5.0-images.tar.gz
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
cd "$ROOT"

VERSION="${VERSION:-2.5.0}"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"
TOOLS_IMAGE="lingshu/tools:${VERSION}"
APP_IMAGE="lingshu/app:${VERSION}"
ANTSWORD_IMAGE="lingshu/antsword:${VERSION}"
ARCHIVE="lingshu-${VERSION}-images.tar.gz"

# 部分环境 docker 需要 sudo（用户不在 docker 组）。优先免密 sudo，
# 不可用时回退到无 sudo（用户已在 docker 组）。也可显式 SUDO="" 覆盖。
#
# 注意：sudo 需要密码时本脚本无法交互输入——请先 `sudo -v` 缓存凭据，
# 或把用户加入 docker 组（推荐）：
#   sudo usermod -aG docker $USER && newgrp docker
if [ -z "${SUDO+x}" ]; then
  if docker info >/dev/null 2>&1; then SUDO=""
  elif sudo -n docker info >/dev/null 2>&1; then SUDO="sudo -n"
  else
    echo "错误：docker 不可用。请把当前用户加入 docker 组：" >&2
    echo "  sudo usermod -aG docker \$USER && newgrp docker" >&2
    exit 1
  fi
fi

log() { printf '\033[1;36m[导出]\033[0m %s\n' "$*"; }

for image in "$TOOLS_IMAGE" "$APP_IMAGE"; do
  if ! $SUDO docker image inspect "$image" >/dev/null 2>&1; then
    echo "错误：镜像不存在 $image。请先运行 ./scripts/build-images.sh" >&2
    exit 1
  fi
done

# AntSword 是可选组件（WebShell 管理）。镜像存在就一起打包，
# 不存在只告警不阻断——客户不用 AntSword 时不需要它。
IMAGES=("$TOOLS_IMAGE" "$APP_IMAGE")
if $SUDO docker image inspect "$ANTSWORD_IMAGE" >/dev/null 2>&1; then
  IMAGES+=("$ANTSWORD_IMAGE")
else
  log "警告：$ANTSWORD_IMAGE 不存在，跳过（AntSword 为可选组件）"
fi

mkdir -p "$OUT_DIR"
target="$OUT_DIR/$ARCHIVE"

log "打包 ${IMAGES[*]} → $target"
# 用管道直接 gzip，避免落一个几 GB 的中间 tar
$SUDO docker save "${IMAGES[@]}" | gzip -1 > "$target"

size=$(du -h "$target" | cut -f1)
log "完成：$target（$size）"

# 同时导出 compose 与 env 模板，客户现场照着做即可
cp docker-compose.yml "$OUT_DIR/"
cp .env.example "$OUT_DIR/env.example"
cp scripts/import-images.sh "$OUT_DIR/"
cat > "$OUT_DIR/README-离线部署.txt" <<EOF
灵枢 ${VERSION} 离线部署
==================================================
现场步骤（Linux 宿主机，或 Windows 的 WSL2 内）：

1. 确认 Docker 可用：
     docker info

2. 导入镜像（约 2-3 分钟）：
     ./import-images.sh ${ARCHIVE}

3. 准备目录与配置：
     mkdir -p volumes
     cp env.example .env
     vi .env      # 必须改：LINGSHU_SUPERADMIN_PASSWORD
                  # 按需填：模型 API Key（也可启动后在 Web 界面配置）

4. 启动：
     docker compose up -d
     docker compose logs -f

5. 浏览器打开 http://<本机IP>:8080
   默认账号 admin / <你在 .env 里设的超管密码>
   ⚠ 首次登录后立即在「用户与系统设置」改密。

数据目录（务必纳入备份）：
  ./volumes/data        账号、会话索引、模型加密配置与密钥
  ./volumes/taskmemory  任务状态、RAG 向量库
  ./volumes/workdir     会话工作区与产物
  ./volumes/reports     PDF 报告
  ./volumes/longmemory  长期记忆
  ./volumes/rag         知识库语料

重要限制：
  - 卷必须放本地磁盘（ext4/xfs）。不要放 NFS/SMB，Windows 下不要放
    /mnt/c（9p 文件系统不支持 flock，会写坏数据库）。
  - 只支持单副本运行，不要 docker compose up --scale lingshu=2。
  - 容器内已关闭 AntSword（Electron WebShell 工具）。需要时改用
    完整镜像变体并设 LINGSHU_ANTSWORD_AUTOSTART=1。
EOF

log "附带文件已写入 $OUT_DIR（compose / env 模板 / 导入脚本 / 部署说明）"
ls -lh "$OUT_DIR"