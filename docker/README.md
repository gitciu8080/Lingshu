# 灵枢容器化部署

本目录与仓库根的几个文件共同构成容器化方案。**本方案不修改 `Kali-Linux-embed-Version` 分支**，全部改动在 `docker-version-1214` 分支上。

## 文件清单

| 文件 | 作用 |
|---|---|
| `Dockerfile.tools` | 工具厚层：`kali-linux-headless` + 全套安全工具 + WeasyPrint 系统库 |
| `Dockerfile` | 应用薄层：前端构建 + Python 依赖 + 项目代码（`FROM lingshu/tools`） |
| `.dockerignore` | 排除运行时数据、AntSword 200MB+ Electron、tests/docs 等 |
| `docker-compose.yml` | 单服务 + 6 个持久卷 + 特权声明 + healthcheck |
| `docker/entrypoint.sh` | 确保 6 个卷目录存在可写，然后 exec 交出 PID 1 |
| `scripts/build-images.sh` | 构建两个镜像（工具层可独立重建） |
| `scripts/export-images.sh` | 打包成离线 tar.gz，附带 compose/env 模板与部署说明 |
| `scripts/import-images.sh` | 现场导入并校验 |

## 为什么是「分层构建」而不是「两个运行时容器」

`scoped_shell` 用 `asyncio.create_subprocess_shell` 在**本进程命名空间内**执行命令（`Tools/tooling.py:_run_scoped_command`）。工具必须与 Python 进程共享文件系统与网络命名空间：

```
lingshu/tools:2.5.0   ← 工具 + 系统库（~5GB，工具升级时才重建）
        ↓ FROM
lingshu/app:2.5.0     ← Python 依赖 + 代码 + 前端（薄层，日常改动秒级重建）
```

运行时仍是**单个容器**。若要做成 app 容器 + tools sidecar（经 SSH 执行），需改造整条命令执行链路（约 30 处调用点），不在本轮范围。

## 快速开始（Linux / WSL2）

```bash
# 1. 构建（首次约 20-40 分钟，主要花在工具层 apt）
./scripts/build-images.sh

# 2. 配置
cp .env.example .env
vi .env          # 必须改 LINGSHU_SUPERADMIN_PASSWORD

# 3. 启动
docker compose up -d
docker compose logs -f lingshu

# 4. 访问
curl http://127.0.0.1:8080/api/version
# 浏览器打开 http://localhost:8080，账号 admin / 你设的密码
```

## Windows 用户（WSL2）

```powershell
wsl --install -d Ubuntu-24.04
```

WSL2 内装 Docker Engine 后按上面步骤操作。**关键约束**：

- 卷目录必须放 WSL2 的 ext4（如 `~/lingshu/volumes`），**不能放 `/mnt/c/...`**
  - `/mnt/c` 是 9p 文件系统，不支持 `flock`
  - Milvus Lite 用文件锁，SQLite WAL 也依赖可靠锁 → 放在那里会写坏数据
- 浏览器在 Windows 侧打开 `http://localhost:8080`（WSL2 自动端口转发）

## 客户离线交付

```bash
# 打包侧（有网）
./scripts/build-images.sh
./scripts/export-images.sh        # → dist/lingshu-2.5.0-images.tar.gz (~2.5GB)

# 现场（无网）
./import-images.sh lingshu-2.5.0-images.tar.gz
cp env.example .env && vi .env
docker compose up -d
```

`export-images.sh` 会把 `docker-compose.yml`、`env.example`、`import-images.sh` 和一份 `README-离线部署.txt` 一起放进输出目录。

## 数据卷

| 卷 | 容器路径 | 内容 | 必需性 |
|---|---|---|---|
| `./volumes/data` | `/app/data` | users.db、`model_api.key`、加密的模型配置 | **必须**（丢 key = API Key 全废） |
| `./volumes/taskmemory` | `/app/.TaskMemory` | MissionState JSON、RAG 向量库 | **必须** |
| `./volumes/workdir` | `/app/WorkDir` | 会话工作区、artifacts、trash | **必须** |
| `./volumes/reports` | `/app/.Reports` | PDF 报告 | 建议 |
| `./volumes/longmemory` | `/app/.LongMemory` | 长期记忆 | 建议 |
| `./volumes/rag` | `/app/.RAG` | 知识库语料 | 建议 |

`workdir` 必须是**单个卷**：`retention.py` 用 `os.replace` 把会话目录零拷贝搬进 `trash/`，跨设备会 `EXDEV` 失败（清理静默失效）。

## 关键限制

| 限制 | 原因 |
|---|---|
| **只能单副本** | 启动时把非本进程的 active 会话改写为 interrupted；`_active_sessions`/`_resident` 全在内存；Milvus 单进程文件锁 |
| **卷必须本地块设备** | SQLite WAL + Milvus `flock` 在 NFS/SMB/9p 上不可靠 |
| **root 运行** | `nmap` SYN、`tcpdump`、`iptables` 需特权（compose 已声明 `NET_RAW`/`NET_ADMIN`） |
| **AntSword 必须共享主容器网络** | AntSwordMCP 插件有 DNS Rebinding 防护（`_checkHostOrigin`），只接受 `Host: 127.0.0.1:30080` 等白名单值。`config.host` 默认 `127.0.0.1` 时只监听回环，跨容器访问不到；改 `0.0.0.0` 能监听但客户端 Host 头不匹配返回 403；改服务名则容器内 DNS 解析不到自己。因此 compose 用 `network_mode: "service:lingshu"` 共享网络命名空间，主应用访问 `http://127.0.0.1:30080/sse` 天然匹配白名单。**代价**：AntSword 不能单独 `up`（依赖 lingshu 先起），且与主应用共享端口空间（它只用 30080，不冲突） |

## 端口暴露

`docker-compose.yml` 默认绑 `127.0.0.1:8080`（仅本机）。原因：`api.py:1380` 的 `CORSMiddleware` 允许全部来源（`allow_origins=["*"]`, `allow_credentials=True`），直接暴露到公网易被接管。

局域网访问：`LINGSHU_BIND=0.0.0.0 docker compose up -d`，并建议前面放 nginx/caddy 做 TLS 与来源限制。

## 故障排查

**启动后 40s 内 unhealthy**
```bash
docker compose logs lingshu | tail -50
```
常见原因：`data/` 卷属主不可写（容器以 root 跑，通常不会）；`.env` 语法错误。

**PDF 中文乱码**
```bash
docker compose exec lingshu fc-list | grep -i "noto.*cjk"
```
镜像已装 `fonts-noto-cjk`，项目另内置 `frontend/MSYH*.TTC`。两者都在仍乱码，检查 `LINGSHU_PDF_FONT_REGULAR` 是否被设成不存在的路径。

**某个安全工具显示 missing**
```bash
docker compose exec lingshu bash -c 'for c in nmap sqlmap ffuf; do command -v $c || echo "缺 $c"; done'
```
工具层构建日志末尾有完整清单（`=== Lingshu tools layer inventory ===`）。

**数据库写入失败 / Milvus 锁错误**
检查卷所在文件系统：`df -T ./volumes/data` —— 必须是 ext4/xfs，不能是 nfs/cifs/9p。