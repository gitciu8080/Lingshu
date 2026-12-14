# 灵枢 · 应用层（app image）
# ============================================================
# 两层构建：
#   1) node 阶段：构建 React 前端 → webui/dist
#   2) 运行阶段：从 lingshu/tools 继承系统工具，装 Python 依赖与项目代码
#
# 默认工具层镜像用 lingshu/tools:2.5.0，可用 --build-arg TOOLS_TAG 覆盖。
#
# 构建：
#   docker build -t lingshu/app:2.5.0 .                     # 依赖工具层已存在
#   docker build --build-arg TOOLS_TAG=dev -t lingshu/app:dev .
#   或 scripts/build-images.sh（推荐）
# ============================================================

# ── 阶段 1：前端构建 ────────────────────────────────────────
FROM node:22-slim AS webui
WORKDIR /build
# 只拷锁文件先装依赖，最大化层缓存命中
COPY webui/package.json webui/pnpm-lock.yaml ./
RUN corepack enable && corepack prepare pnpm@10.14.0 --activate \
    && pnpm install --frozen-lockfile
COPY webui/ ./
RUN pnpm build

# ── 阶段 2：运行镜像 ────────────────────────────────────────
ARG TOOLS_TAG=2.5.0
FROM lingshu/tools:${TOOLS_TAG}

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    # 容器内关闭 AntSword：避免最长 60s 的 xvfb+Electron 启动窗口，
    # 也不需要在工具层装 GTK/ALSA/NSS 等一整套图形库。
    LINGSHU_ANTSWORD_AUTOSTART=0 \
    # 常驻会话容器上限按容器内存收敛（8GB 机器 16 个较稳妥）
    LINGSHU_SESSION_RESIDENT_MAX=16 \
    # 处置产物落持久卷，避免 /tmp 重启即失
    LINGSHU_QUARANTINE_DIR=/app/WorkDir/containment/quarantine \
    LINGSHU_CONTAINMENT_BACKUP_DIR=/app/WorkDir/containment/backup

WORKDIR /app

# ── Python 依赖（单独一层，代码改动不会触发重装）──────────────
# 用 venv 而非系统 Python：Kali 的 python3 是 externally-managed，pip 直装会被拒。
RUN python3 -m venv /opt/lingshu-venv
ENV PATH="/opt/lingshu-venv/bin:${PATH}"

COPY requirements.txt ./
RUN pip install --upgrade pip setuptools wheel \
    && pip install -r requirements.txt

# ── 项目代码 ────────────────────────────────────────────────
# .dockerignore 已排除 WorkDir/data/.TaskMemory/.git/tests/lunwen/docs
# 以及 AntSword 的 200MB+ Electron 目录。
COPY . .
# 前端构建产物覆盖源码目录（源码里可能残留旧 dist）
COPY --from=webui /build/dist /app/webui/dist

# ── 运行期目录（compose 会挂卷覆盖，这里先建出结构与权限）──────
RUN mkdir -p /app/data /app/.TaskMemory /app/WorkDir /app/.Reports \
             /app/.LongMemory /app/.RAG \
             /app/WorkDir/containment/quarantine /app/WorkDir/containment/backup \
    && chmod +x /app/docker/entrypoint.sh

EXPOSE 8080

# 健康检查：/api/version 免鉴权（api.py 的 _AUTH_SKIP_PATHS），
# 不依赖数据库就绪，能区分"进程起来了"和"还没起"。
HEALTHCHECK --interval=20s --timeout=5s --start-period=40s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/api/version || exit 1

# 用 uvicorn CLI 而不是 `python api.py`：api.py 的 __main__ 硬编码 8080，
# CLI 形态便于覆盖 host/port 与优雅停机窗口（SSE 长连接必须限时）。
ENTRYPOINT ["/app/docker/entrypoint.sh"]
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8080", \
     "--timeout-graceful-shutdown", "5"]