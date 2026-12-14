#!/bin/sh
# 灵枢容器入口：只做"确保目录存在且可写"，然后 exec 交出 PID 1 给 CMD。
#
# 为什么需要它：compose 会把卷挂到 data/.TaskMemory/WorkDir 等路径，
# 空卷首次挂载时目录属主是 root（本镜像就以 root 跑，故可写），但
# 子目录（如 WorkDir/containment/quarantine）不会自动创建——应用启动
# 到第一次处置动作时才会 mkdir，若卷权限异常会在任务中途失败。
# 这里提前建出来，把失败提前到启动阶段。
#
# 不使用 set -e：单个 mkdir 失败不应阻止服务启动（应用自身也有 mkdir，
# 且缺目录只影响对应可选能力）。错误打到 stderr 供排查。
set -u

log() { printf '[entrypoint] %s\n' "$*" >&2; }

APP_ROOT="${LINGSHU_APP_ROOT:-/app}"

for dir in \
    "$APP_ROOT/data" \
    "$APP_ROOT/.TaskMemory" \
    "$APP_ROOT/WorkDir" \
    "$APP_ROOT/.Reports" \
    "$APP_ROOT/.LongMemory" \
    "$APP_ROOT/.RAG" \
    "${LINGSHU_QUARANTINE_DIR:-$APP_ROOT/WorkDir/containment/quarantine}" \
    "${LINGSHU_CONTAINMENT_BACKUP_DIR:-$APP_ROOT/WorkDir/containment/backup}" \
    "${LINGSHU_WORKSPACE_ROOT:-$APP_ROOT/WorkDir/v2}"
do
    mkdir -p "$dir" 2>/dev/null || { log "警告：无法创建目录 $dir"; continue; }
    if [ ! -w "$dir" ]; then
        log "警告：目录不可写 $dir（检查卷挂载与属主）"
    fi
done

# 数据库文件若由宿主预置且属主不符，SQLite 会报 "attempt to write a readonly
# database"。这里不做 chown（避免误改客户数据属主），只提示。
for db in "$APP_ROOT/data/users.db" "$APP_ROOT/data/agentscope.db"; do
    if [ -f "$db" ] && [ ! -w "$db" ]; then
        log "警告：$db 不可写——请确认卷挂载的用户与属主一致"
    fi
done

# 首个参数是可执行文件时直接 exec；否则按 shell 处理（便于调试时
# `docker run --entrypoint /app/docker/entrypoint.sh lingshu/app sh`）。
if [ "$#" -gt 0 ]; then
    exec "$@"
fi
exec uvicorn api:app --host 0.0.0.0 --port 8080 --timeout-graceful-shutdown 5