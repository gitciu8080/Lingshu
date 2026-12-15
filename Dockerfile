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

# ── 全局 ARG（必须声明在第一个 FROM 之前）──────────────────
# Docker 规则：只有第一个 FROM 之前的 ARG 才能被后续 FROM 引用。
# 之前把 ARG TOOLS_TAG 放在第二阶段 FROM 前，导致解析成空字符串，
# 报 "failed to parse stage name lingshu/tools:: invalid reference format"。
ARG TOOLS_TAG=2.5.0
ARG NPM_REGISTRY=https://registry.npmmirror.com
ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple

# ── 阶段 1：前端构建 ────────────────────────────────────────
FROM node:22-slim AS webui
WORKDIR /build

# 国内网络下 corepack 拉 pnpm 常失败（实测 `corepack prepare` 报成功但
# `pnpm not found`——shim 没建出来）。改用 npm 直装指定版本，并换淘宝源。
# ARG 让客户可用 --build-arg 切换回官方源。
ARG NPM_REGISTRY=https://registry.npmmirror.com
RUN npm config set registry "$NPM_REGISTRY" \
    && npm install -g pnpm@10.14.0 \
    && pnpm --version

# 只拷锁文件先装依赖，最大化层缓存命中
COPY webui/package.json webui/pnpm-lock.yaml ./
RUN pnpm config set registry "$NPM_REGISTRY" \
    && pnpm install --frozen-lockfile
COPY webui/ ./
RUN pnpm build

# ── 阶段 2：运行镜像 ────────────────────────────────────────
# 继承工具层（ARGS 已在文件顶部声明，此处可直接引用）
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

# pip 环境变量兜底（对 requirements 里的间接依赖也生效）：
# 慢链路下靠环境变量比命令行参数覆盖更全面。
ENV PIP_DEFAULT_TIMEOUT=120 \
    PIP_RETRIES=10 \
    PIP_NO_CACHE_DIR=1

# ── Python 依赖（单独一层，代码改动不会触发重装）──────────────
# 用 venv 而非系统 Python：Kali 的 python3 是 externally-managed，pip 直装会被拒。
# 约 300 个包，其中 fpylll/gmpy2/cysignals 需要编译（工具层已装 gmp/mpfr/mpc）。
# 国内网络下走清华源；ARG 允许客户切回官方源。
ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
# 阶段 2 也要用 npm 源（mermaid 子项目的 npm ci），需在本阶段重声明
ARG NPM_REGISTRY=https://registry.npmmirror.com
RUN python3 -m venv /opt/lingshu-venv
ENV PATH="/opt/lingshu-venv/bin:${PATH}"

COPY requirements.txt ./
COPY docker/constraints.txt ./
# 实测坑：加 `--extra-index-url https://pypi.org/simple` 会让 pip 对**每个包**
# 同时查询两个源，pypi.org 在国内抖动时整个安装被拖到 10KB/s 以下
# （实测 botocore 14MB 卡 20 分钟）。只留单一国内源。
#
# 另外 `--timeout 120` 比默认 15s 更宽松：大包（botocore 14MB、numpy 20MB）
# 在慢链路上容易触发默认超时；`--retries 10` 覆盖偶发断流。
#
# -c constraints.txt：把 rapidocr 间接依赖的 opencv-python(GUI) 钉到 headless。
RUN pip install --upgrade pip setuptools wheel \
        --index-url "$PIP_INDEX_URL" \
        --timeout 120 --retries 10 \
    && pip install -r requirements.txt -c constraints.txt \
        --index-url "$PIP_INDEX_URL" \
        --timeout 120 --retries 10

# ── 强制 cv2 回退 headless ──────────────────────────────────
# 实测坑：constraints 只约束「同名包」的版本，无法阻止
#   rapidocr-onnxruntime → opencv-python>=4.5.1.48
# 这个**不同分发包名**被解析进来。两个 wheel 都写同一个 cv2/ 目录，
# 安装顺序里 opencv-python 在后（字母序），最终 GUI 版覆盖 headless。
# 容器无 X11，GUI 版 `import cv2` 会抛 ImportError。
# 处理：卸掉 GUI 版（它会按 RECORD 删掉自己写入的 cv2 文件），
# 再强制重装 headless，保证磁盘上的 cv2 是 headless 那份。
RUN pip uninstall -y opencv-python \
    && pip install --force-reinstall --no-deps \
         opencv-python-headless==5.0.0.93 \
         --index-url "$PIP_INDEX_URL" --timeout 120 --retries 10 \
    && python -c "import cv2; print('  [ok] cv2 headless', cv2.__version__)"

# ── Mermaid 渲染器依赖（PDF 流程图）──────────────────────────
# Tools/WeasyReport.py:424-443 调 node 跑
#   Skills/beautiful-mermaid/scripts/render.js
# 依赖 beautiful-mermaid + sharp（原生模块）。
#
# ⚠ 必须放在 `COPY . .` **之前**（2026-12-15 优化）：
# 之前这段在 COPY . . 之后，导致**任何代码改动都会让 npm ci 缓存失效**，
# 每次重建都白跑 5~15 分钟的 npm 安装（实测构建从 ~4 分钟涨到 ~20 分钟）。
# 移到前面后只依赖 package.json / package-lock.json——这两个文件很少变，
# 缓存稳定命中；代码改动不再触发重装。
#
# 实测坑：npm 11+ 默认阻止 install scripts（`npm warn install-scripts ...
# blocked because they are not covered by allowScripts`），sharp 的原生
# 二进制因此装不上，11 秒就"成功"返回但实际不可用。
# 必须加 --ignore-scripts=false。
#
# 验证方式：beautiful-mermaid 是纯 ESM（package.json 的 exports 只有
# `import` 条件），`require()` 会抛 ERR_PACKAGE_PATH_NOT_EXPORTED。
# 必须用 `node --input-type=module` + 动态 import 验证。
WORKDIR /app/Skills/beautiful-mermaid
COPY Skills/beautiful-mermaid/package.json Skills/beautiful-mermaid/package-lock.json ./
RUN (npm config set registry "$NPM_REGISTRY" 2>/dev/null || true) \
    && timeout 900 npm ci --omit=dev --no-audit --no-fund --ignore-scripts=false \
    && node --input-type=module -e "import('beautiful-mermaid').then(m => console.log('  [ok] beautiful-mermaid 已加载，导出:', Object.keys(m).length, '项'))" \
    && node --input-type=module -e "import('sharp').then(() => console.log('  [ok] sharp 原生模块可用'))" \
    && echo "  [ok] beautiful-mermaid 依赖就绪" \
    || echo "  [warn] beautiful-mermaid 依赖安装失败，PDF 流程图将降级为源码块"
WORKDIR /app

# ── 项目代码 ────────────────────────────────────────────────
# .dockerignore 已排除 WorkDir/data/.TaskMemory/.git/tests/lunwen/docs
# 以及 AntSword 的 200MB+ Electron 目录。
# 注意：node_modules 在 .dockerignore 里，因此这一步不会覆盖上面装好的依赖。
COPY . .
# 前端构建产物覆盖源码目录（源码里可能残留旧 dist）
COPY --from=webui /build/dist /app/webui/dist

# ── 运行期目录（compose 会挂卷覆盖，这里先建出结构与权限）──────
RUN mkdir -p /app/data /app/.TaskMemory /app/WorkDir /app/.Reports \
             /app/.LongMemory /app/.RAG \
             /app/WorkDir/containment/quarantine /app/WorkDir/containment/backup \
    && chmod +x /app/docker/entrypoint.sh

# ── IDA Pro 挂载点（商业授权，不随镜像分发）────────────────────
# compose 会把宿主安装目录挂进来（只读）。这里只建空目录占位。
#
# ⚠⚠ 关键约束（2026-12-15 实测，绕了 2 小时）：
#   IDA 会解析 IDADIR 的**真实路径**（realpath）后与 ~/.idapro/ida.reg 里
#   记录的安装路径比对。挂到 /opt/ida 再建符号链接**不够**——realpath
#   解析回 /opt/ida 后与记录失配，open_database 静默 exit 1（无 stderr）。
#   因此默认挂载路径必须与 ida.reg 里记录的路径一致。
#   默认取 /home/kali/ida-pro-9.1（本项目开发机的 IDA 安装路径）；
#   客户环境用 IDA_HOST_DIR 覆盖，并同步改容器内路径。
#
# 依赖链（缺一不可，均已实测）：
#   1. libpython3.13 + python3.13  → IDAPython 插件硬编码加载
#   2. ida-pro-mcp + idapro 装入 **系统 Python 3.13**（不是 venv 3.14）
#      → venv 解释器 import idapro 会段错误
#   3. idalib-mcp 的 shebang 必须是 #!/usr/bin/python3.13
#   4. ~/.idapro/ida.reg 必须挂进来（EULA 接受状态）
ARG IDA_MOUNT=/home/kali/ida-pro-9.1
ENV LINGSHU_IDA_DIR=${IDA_MOUNT} \
    IDADIR=${IDA_MOUNT} \
    LINGSHU_IDA_PYTHON=/usr/bin/python3.13
# 三个包缺一不可：
#   ida-pro-mcp  → 提供 idalib-mcp 入口（MCP 协议层）
#   idapro       → IDA 官方 Python 绑定（idalib），靠 IDADIR 加载
#   libsecret1   → idapro 的密钥存储（缺了只告警，装上更干净）
#
# ⚠ 必须装进 **系统 Python 3.13**，不能装进 venv：
#   venv 是 3.14，idalib-mcp 用 venv 解释器启动时 import idapro 会段错误。
#   装到系统 3.13 后 /usr/local/bin/idalib-mcp 的 shebang 指向 3.13。
#   同时**不要**在 venv 里装 ida-pro-mcp——否则 PATH 里 venv 优先，
#   Reserve.py 会解析到错误的启动器。
#
# ⚠ ida-pro-mcp 必须 **2.0.0**（GitHub main 分支）：
#   1.4.0（PyPI 最新）的入口是 ida_pro_mcp.idalib_server，CLI 要求
#   input_path 位置参数、**没有 --stdio**；2.0.0 改成 idalib_supervisor
#   并支持 --stdio。agent/Reserve.py:302 传的是 args=["--stdio"]，
#   只有 2.0.0 能跑。实测 1.4.0 启动报
#   "the following arguments are required: input_path"。
#
# ⚠ 2.0.0 只发布在 GitHub main 分支，PyPI 上没有（PyPI 最高 1.4.0）。
#   容器构建时 GitHub 在国内不可达，因此把源码包直接打进镜像
#   （ida-mcp-src/，1.2MB 纯 Python，与 gdb-mcp-src 同思路）。
#   安装方式：拷到 site-packages + 手写入口脚本（等价于 pip install）。
#
# ⚠ ida-pro-mcp 依赖 mcp v1 API（`mcp.server.fastmcp`），
#   mcp 2.x 把 FastMCP 改名为 MCPServer。系统 3.13 里必须钉 mcp<2。
#   注意 venv 里的 mcp 是 1.29.0（requirements.txt 钉的），两者互不影响。
COPY ida-mcp-src/ida_pro_mcp/ /usr/local/lib/python3.13/dist-packages/ida_pro_mcp/
COPY ida-mcp-src/ida_pro_mcp-2.0.0.dist-info/ /usr/local/lib/python3.13/dist-packages/ida_pro_mcp-2.0.0.dist-info/
# ── IDA Python 运行时（deb 预置 + dpkg -x 解包）──────────────
# 实测（2026-12-15）：目标机网络对 kali 源极差——
#   南大源 apt-get update 15.9s 且大 deb 静默停滞（3 分钟无输出）；
#   阿里云源 3 分钟超时且找不到包；USTC 不可达。
# 构建时 apt 装 4 个包会稳定卡死。
#
# 方案：deb 预下载到构建上下文 docker/ida-debs/，用 **dpkg -x 直接解包**
# 到 /（不是 dpkg -i）。为什么不用 -i：
#   python3.13 的 postinst 会执行 `/usr/bin/python3.13`——而此时它自己
#   还没装好，鸡生蛋 → postinst 退出 127 → 包处于半装状态。
#   dpkg -x 只解包不跑脚本，装完再 ensurepip 补 pip，效果等价且稳定。
#
# 依赖顺序（必须按此顺序解包，否则 python3.13 找不到 stdlib）：
#   libpython3.13-minimal → libpython3.13-stdlib → libpython3.13
#   → python3.13-minimal → python3.13 → python3.13-venv
#
# 下载：./scripts/fetch-ida-debs.sh（产物已 gitignore，构建前先跑）
COPY docker/ida-debs/ /tmp/ida-debs/
RUN mkdir -p ${IDA_MOUNT} /root/.local/bin \
    && (cd /tmp/ida-debs \
        && for f in libpython3.13-minimal.deb libpython3.13-stdlib.deb \
                    libpython3.13.deb python3.13-minimal.deb \
                    python3.13.deb python3.13-venv.deb; do \
             [ -f "$f" ] && dpkg -x "$f" / || echo "  [warn] 缺少 $f"; \
           done \
        && echo "  [ok] IDA Python 运行时已解包（dpkg -x）") \
    && rm -rf /tmp/ida-debs \
    && (command -v python3.13 >/dev/null 2>&1 \
        && (/usr/bin/python3.13 -m pip --version >/dev/null 2>&1 \
            || /usr/bin/python3.13 -m ensurepip --upgrade >/dev/null 2>&1) \
        && /usr/bin/python3.13 -m pip install --break-system-packages -q \
             "mcp<2" "idapro>=0.0.9" "tomli-w>=1.0.0" \
             --index-url "$PIP_INDEX_URL" --timeout 120 --retries 10 \
        && echo "  [ok] mcp<2 + idapro + tomli-w 已装入 Python 3.13" \
        || echo "  [warn] python3.13 不可用，IDA MCP 未安装") \
    && printf '%s\n' \
        '#!/usr/bin/python3.13' \
        '"""idalib-mcp 启动器（与 dist-info entry_points 等价）。"""' \
        'import sys' \
        'from ida_pro_mcp.idalib_supervisor import main' \
        'if __name__ == "__main__":' \
        '    sys.exit(main())' \
        > /usr/local/bin/idalib-mcp \
    && chmod +x /usr/local/bin/idalib-mcp \
    && ln -sf /usr/local/bin/idalib-mcp /root/.local/bin/idalib-mcp \
    && echo "  [ok] idalib-mcp -> /usr/local/bin/idalib-mcp (Python 3.13)" \
    && (/usr/bin/python3.13 -c "import ida_pro_mcp.idalib_supervisor; print('  [ok] idalib_supervisor 导入成功（2.0.0）')" 2>/dev/null \
        || echo "  [warn] idalib_supervisor 导入失败（检查 ida-mcp-src）")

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