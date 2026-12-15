#!/usr/bin/env bash
# 预下载 IDA Python 运行时 deb 包（构建上下文用）
# ============================================================
# 为什么需要预下载：目标机网络对 kali 源极差（2026-12-15 实测）——
#   南大源 apt-get update 15.9s 且大 deb 静默停滞（3 分钟无输出）；
#   阿里云源 3 分钟超时且找不到包；USTC 不可达。
# 构建时 apt 装 4 个包会稳定卡死，因此把 deb 预置到构建上下文，
# Dockerfile 用 `dpkg -x` 直接解包（不走网络、不跑 postinst）。
#
# 用法（在能访问 kali 源的机器上执行一次）：
#   ./scripts/fetch-ida-debs.sh
#   docker build ...    # 之后构建不再依赖 kali 源
#
# 换源：MIRROR=https://mirrors.ustc.edu.cn/kali ./scripts/fetch-ida-debs.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
OUT_DIR="$ROOT/docker/ida-debs"

MIRROR="${MIRROR:-http://mirror.nju.edu.cn/kali}"
# kali-rolling 当前版本（2026-12 快照）；包版本升级时改这里
PY_VER="3.13.15-1"

log() { printf '\033[1;36m[fetch]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[fail]\033[0m %s\n' "$*" >&2; }

mkdir -p "$OUT_DIR"
cd "$OUT_DIR"

# 依赖顺序（Dockerfile 按此顺序 dpkg -x 解包）
PY_PKGS=(
    libpython3.13-minimal
    libpython3.13-stdlib
    libpython3.13
    python3.13-minimal
    python3.13
    python3.13-venv
)

failed=0
for pkg in "${PY_PKGS[@]}"; do
    deb="${pkg}.deb"
    url="$MIRROR/pool/main/p/python3.13/${pkg}_${PY_VER}_amd64.deb"

    # 已存在且完整 → 跳过（dpkg-deb -f 能读出包名说明归档完整）
    if [ -f "$deb" ] && dpkg-deb -f "$deb" Package >/dev/null 2>&1; then
        log "跳过（已存在且完整）：$deb"
        continue
    fi
    rm -f "$deb"

    log "下载 $url"
    # --retry 5：kali 源在国内经常断流；-C - 断点续传
    if timeout 900 curl -fsSL --retry 5 --retry-delay 3 -o "$deb" "$url"; then
        # 完整性校验：能读出 Package 字段才算完整（截断的归档会失败）
        if dpkg-deb -f "$deb" Package >/dev/null 2>&1; then
            log "  [ok] $deb ($(du -h "$deb" | cut -f1))"
        else
            err "  [corrupt] $deb 下载不完整，已删除"
            rm -f "$deb"
            failed=1
        fi
    else
        err "  [fail] $deb"
        rm -f "$deb"
        failed=1
    fi
done

if [ "$failed" -ne 0 ]; then
    err "部分包下载失败，请重跑本脚本（已完整的包会跳过）"
    exit 1
fi

log "全部就绪：$OUT_DIR"
ls -lh "$OUT_DIR"/*.deb
