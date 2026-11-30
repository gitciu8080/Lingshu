/* 发现与报告面板：证据记录（kind 筛选 / 搜索 / Markdown 渲染 / 验证徽章）
   + 任务产物（解析 artifacts/manifest.jsonl sidecar，把 tool-0001 目录下的
   stdout.txt 这类裸路径还原成「角色 → 调用（命令/返回码）→ 文件」的分组树）。
   数据源：/intel 的 evidence_records、/artifacts 列表、
   /artifacts/file?path=artifacts/manifest.jsonl sidecar。 */
import { memo, useEffect, useMemo, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import {
  ChevronDown,
  ChevronRight,
  Download,
  Eye,
  LoaderCircle,
  Search,
  X,
} from "lucide-react";
import { api } from "./api";

/* ── 证据记录 ── */

export type EvidenceRecordInput = {
  id?: string;
  source?: string;
  kind?: string;
  summary?: string;
  category?: string;
  confidence?: number;
  created_at?: string;
  artifact?: string;
  verification?: {
    status?: string;
    replay_command?: string;
    detail?: string;
  } | null;
};

export const EVIDENCE_KIND_LABELS: Record<string, string> = {
  attack_report: "攻击报告",
  expert_report: "侦察报告",
  recon_report: "侦察报告",
  reverse_report: "逆向报告",
  tool_result: "工具结果",
  verdict: "测评判定",
};

export function evidenceKindLabel(kind?: string): string {
  return EVIDENCE_KIND_LABELS[kind || ""] || kind || "证据";
}

function evidenceKindTone(kind?: string): string {
  if (kind === "attack_report") return "err";
  if (kind === "reverse_report") return "brain";
  if (kind === "expert_report" || kind === "recon_report") return "info";
  return "";
}

/** 证据按 kind 聚合计数（面板筛选 chips 用）。 */
export function evidenceKinds(
  records: EvidenceRecordInput[],
): { kind: string; label: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const record of records) {
    const key = record.kind || "other";
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  return [...counts.entries()]
    .map(([kind, count]) => ({ kind, label: evidenceKindLabel(kind), count }))
    .sort((a, b) => b.count - a.count || a.kind.localeCompare(b.kind));
}

export function filterEvidence(
  records: EvidenceRecordInput[],
  kind: string,
  query: string,
): EvidenceRecordInput[] {
  const needle = query.trim().toLowerCase();
  return records.filter((record) => {
    if (kind && (record.kind || "other") !== kind) return false;
    if (!needle) return true;
    return `${record.id || ""}${record.source || ""}${record.summary || ""}`
      .toLowerCase()
      .includes(needle);
  });
}

function verificationBadge(status?: string): { label: string; tone: string } {
  if (status === "verified") return { label: "已验证", tone: "st-ok" };
  if (status === "failed") return { label: "验证失败", tone: "st-err" };
  if (status === "skipped") return { label: "未重放", tone: "st-dim" };
  return { label: "未验证", tone: "" };
}

const MarkdownContent = memo(function MarkdownContent({ children }: { children: string }) {
  return (
    <ReactMarkdown
      remarkPlugins={[remarkGfm]}
      components={{
        a: ({ children: label, ...props }) => (
          <a {...props} target="_blank" rel="noreferrer">{label}</a>
        ),
      }}
    >
      {children}
    </ReactMarkdown>
  );
});

function formatTime(value?: string): string {
  return String(value || "").slice(0, 19).replace("T", " ");
}

export function EvidencePanel({ records }: {
  records: EvidenceRecordInput[];
}) {
  const [kind, setKind] = useState("");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<EvidenceRecordInput | null>(null);
  const kinds = useMemo(() => evidenceKinds(records), [records]);
  const verifiedCount = records.filter(
    (record) => record.verification?.status === "verified",
  ).length;
  const visible = useMemo(
    () => filterEvidence(records, kind, query),
    [records, kind, query],
  );
  return (
    <>
      <section className="report-card">
        <header>
          证据记录 <span>{records.length}</span>
          <span className="ev-verified">已验证 {verifiedCount}</span>
        </header>
        <div className="ev-filters">
          <button type="button"
            className={`chip ${kind === "" ? "selected" : ""}`}
            onClick={() => setKind("")}>
            全部 {records.length}
          </button>
          {kinds.map((item) => (
            <button key={item.kind} type="button"
              className={`chip ${kind === item.kind ? "selected" : ""}`}
              onClick={() => setKind(kind === item.kind ? "" : item.kind)}>
              {item.label} {item.count}
            </button>
          ))}
          <label className="ev-search">
            <Search size={13} />
            <input value={query} onChange={(event) => setQuery(event.target.value)}
              placeholder="搜索 id / 来源 / 摘要…" />
          </label>
        </div>
        <div className="evidence-records">
          {visible.length ? visible.map((record) => (
            <EvidenceRow key={record.id || `${record.source}-${record.created_at}`}
              record={record} onSelect={setSelected} />
          )) : (
            <p className="mini muted">
              {records.length ? "没有匹配的证据记录。" : "暂无证据记录；侦察与攻击报告登记后在此显示。"}
            </p>
          )}
        </div>
      </section>
      <EvidenceDetailDialog record={selected} onClose={() => setSelected(null)} />
    </>
  );
}

/* 证据行：点击打开详情弹窗（与威胁建模/资产测绘同交互模式） */
function EvidenceRow({ record, onSelect }: {
  record: EvidenceRecordInput;
  onSelect: (record: EvidenceRecordInput) => void;
}) {
  const verification = verificationBadge(record.verification?.status);
  return (
    <button type="button" className="ev-line"
      onClick={() => onSelect(record)} title="点击查看证据详情">
      <span className={`tt-badge ev-kind ${evidenceKindTone(record.kind)}`}>
        {evidenceKindLabel(record.kind)}
      </span>
      <b>{record.source || record.id || "未知来源"}</b>
      <span className={`tt-badge ${verification.tone}`}>{verification.label}</span>
      <small className="ev-time">{formatTime(record.created_at)}</small>
    </button>
  );
}

export function EvidenceDetailDialog({ record, onClose }: {
  record: EvidenceRecordInput | null;
  onClose: () => void;
}) {
  const verification = verificationBadge(record?.verification?.status);
  return (
    <Dialog.Root open={!!record} onOpenChange={(open) => !open && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="overlay" />
        <Dialog.Content className="modal threat-detail-modal">
          <header className="mission-context-header">
            <div>
              <Dialog.Title>证据详情{record?.id ? ` · ${record.id}` : ""}</Dialog.Title>
              <Dialog.Description>{record?.source || "未知来源"}</Dialog.Description>
            </div>
            <Dialog.Close className="icon-button" aria-label="关闭证据详情">
              <X size={17} />
            </Dialog.Close>
          </header>
          <div className="threat-detail-body">
            {record ? (
              <>
                <section className="td-section">
                  <div className="td-meta">
                    <span>类型</span>
                    <b>
                      <span className={`tt-badge ev-kind ${evidenceKindTone(record.kind)}`}>
                        {evidenceKindLabel(record.kind)}
                      </span>
                    </b>
                    <span>验证状态</span>
                    <b><span className={`tt-badge ${verification.tone}`}>{verification.label}</span></b>
                    <span>置信度</span>
                    <b>{record.confidence != null ? `${Math.round(record.confidence * 100)}%` : "—"}</b>
                    <span>分类</span>
                    <b>{record.category || "—"}</b>
                    <span>登记时间</span>
                    <b>{formatTime(record.created_at) || "—"}</b>
                  </div>
                </section>
                <section className="td-section">
                  <h3>证据摘要</h3>
                  <div className="td-report agent-body">
                    <MarkdownContent>{record.summary || "（无摘要）"}</MarkdownContent>
                  </div>
                </section>
                {record.verification?.replay_command ? (
                  <section className="td-section">
                    <h3>重放命令</h3>
                    <pre className="ev-replay">{record.verification.replay_command}</pre>
                  </section>
                ) : null}
                {record.verification?.detail ? (
                  <section className="td-section">
                    <h3>验证结论</h3>
                    <p className="mini">{record.verification.detail}</p>
                  </section>
                ) : null}
                {record.artifact ? (
                  <section className="td-section">
                    <h3>关联产物</h3>
                    <p className="mini">{record.artifact}</p>
                  </section>
                ) : null}
              </>
            ) : null}
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/* ── 任务产物 ── */

export type ManifestEntry = {
  timestamp?: string;
  role?: string;
  tool?: string;
  command?: string;
  started_at?: string;
  finished_at?: string;
  returncode?: number | null;
  timed_out?: boolean;
  command_index?: number;
  stdout?: { path?: string; bytes?: number };
  stderr?: { path?: string; bytes?: number };
  file?: string;
  url?: string;
};
export type ManifestMeta = {
  role: string;
  tool: string;
  command: string;
  returncode: number | null;
  timedOut: boolean;
  startedAt: string;
};

/** manifest.jsonl 逐行解析：坏行跳过，不因单行损坏丢整份元数据。 */
export function parseManifest(text: string): ManifestEntry[] {
  const entries: ManifestEntry[] = [];
  for (const line of String(text || "").split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const value = JSON.parse(trimmed);
      if (value && typeof value === "object") entries.push(value as ManifestEntry);
    } catch { /* 坏行跳过 */ }
  }
  return entries;
}

/** 产物路径 → 调用元数据：shell 输出走 stdout/stderr.path，截图走 file 字段。 */
export function buildArtifactIndex(
  entries: ManifestEntry[],
): Map<string, ManifestMeta> {
  const index = new Map<string, ManifestMeta>();
  for (const entry of entries) {
    const meta: ManifestMeta = {
      role: String(entry.role || "agent"),
      tool: String(entry.tool || "unknown"),
      command: String(entry.command || entry.url || ""),
      returncode: entry.returncode ?? null,
      timedOut: Boolean(entry.timed_out),
      startedAt: String(entry.started_at || entry.timestamp || ""),
    };
    for (const path of [entry.stdout?.path, entry.stderr?.path, entry.file]) {
      if (path) index.set(String(path), meta);
    }
  }
  return index;
}

export type ArtifactCategory = "tool" | "screenshot" | "ida" | "upload" | "internal" | "other";
export function classifyArtifact(path: string): {
  category: ArtifactCategory;
  role?: string;
  seq?: string;
  file?: string;
} {
  const target = String(path || "");
  const toolMatch = /^artifacts\/([^/]+)\/tool-(\d+)\/([^/]+)$/.exec(target);
  if (toolMatch) {
    return { category: "tool", role: toolMatch[1], seq: toolMatch[2], file: toolMatch[3] };
  }
  const shotMatch = /^artifacts\/([^/]+)\/screenshots\/(.+)$/.exec(target);
  if (shotMatch) {
    return { category: "screenshot", role: shotMatch[1], file: shotMatch[2] };
  }
  if (/^artifacts\/manifest\.jsonl$/.test(target)) {
    return { category: "internal", file: "manifest.jsonl" };
  }
  if (/^artifacts\/[^/]+\/ida_databases\//.test(target)) {
    return { category: "ida", file: target.split("/").pop() };
  }
  if (target.startsWith("input/")) {
    return { category: "upload", file: target.slice("input/".length) };
  }
  if (/^(mission|data|skills|reports)\//.test(target)) {
    return { category: "internal", file: target };
  }
  return { category: "other", file: target };
}

export const ROLE_LABELS: Record<string, string> = {
  recon: "侦察", attack: "攻击", captain: "指挥官",
  reserve: "逆向", agent: "智能体",
};
export function roleLabel(role: string): string {
  return ROLE_LABELS[role] ? `${ROLE_LABELS[role]} ${role}` : role;
}

export type ArtifactFile = {
  path: string;
  size: number;
  meta?: ManifestMeta;
};
export type ArtifactCallGroup = {
  role: string;
  seq: string;
  command: string;
  returncode: number | null;
  timedOut: boolean;
  startedAt: string;
  files: ArtifactFile[];
};
export type ArtifactGroup =
  | { kind: "calls"; role: string; roleLabel: string; calls: ArtifactCallGroup[] }
  | { kind: "files"; title: string; files: ArtifactFile[] };

/** 产物分组：shell 输出按「角色 → 调用」，截图/IDA/上传各成组，系统文件折叠组。 */
export function groupArtifacts(
  artifacts: { path: string; size: number }[],
  index: Map<string, ManifestMeta>,
): ArtifactGroup[] {
  const callsByRole = new Map<string, Map<string, ArtifactCallGroup>>();
  const buckets: Record<"screenshot" | "ida" | "upload" | "internal" | "other", ArtifactFile[]> = {
    screenshot: [], ida: [], upload: [], internal: [], other: [],
  };
  for (const artifact of artifacts) {
    const info = classifyArtifact(artifact.path);
    if (info.category === "internal") {
      buckets.internal.push({ path: artifact.path, size: artifact.size });
      continue;
    }
    if (info.category === "tool") {
      const role = info.role || "agent";
      const meta = index.get(artifact.path);
      const callKey = `tool-${info.seq}`;
      const roleCalls = callsByRole.get(role) || new Map<string, ArtifactCallGroup>();
      let call = roleCalls.get(callKey);
      if (!call) {
        call = {
          role, seq: info.seq || "",
          command: meta?.command || "",
          returncode: meta?.returncode ?? null,
          timedOut: meta?.timedOut ?? false,
          startedAt: meta?.startedAt || "",
          files: [],
        };
        roleCalls.set(callKey, call);
      }
      if (meta && !call.command) call.command = meta.command;
      call.files.push({ path: artifact.path, size: artifact.size, meta });
      callsByRole.set(role, roleCalls);
      continue;
    }
    buckets[info.category as "screenshot" | "ida" | "upload" | "other"].push({
      path: artifact.path, size: artifact.size, meta: index.get(artifact.path),
    });
  }
  const groups: ArtifactGroup[] = [];
  for (const [role, roleCalls] of [...callsByRole.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const calls = [...roleCalls.entries()]
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([, call]) => ({
        ...call,
        files: call.files.sort((a, b) => a.path.localeCompare(b.path)),
      }));
    groups.push({ kind: "calls", role, roleLabel: roleLabel(role), calls });
  }
  if (buckets.screenshot.length) groups.push({ kind: "files", title: "页面截图", files: buckets.screenshot });
  if (buckets.ida.length) groups.push({ kind: "files", title: "IDA 数据库", files: buckets.ida });
  if (buckets.upload.length) groups.push({ kind: "files", title: "用户上传", files: buckets.upload });
  if (buckets.other.length) groups.push({ kind: "files", title: "其他产物", files: buckets.other });
  if (buckets.internal.length) groups.push({ kind: "files", title: "系统与数据", files: buckets.internal });
  return groups;
}

function artifactFileLabel(path: string): string {
  const name = path.split("/").pop() || path;
  if (name === "stdout.txt") return "标准输出";
  if (name === "stderr.txt") return "错误输出";
  return name;
}

const TEXT_ARTIFACT_RE =
  /\.(?:txt|log|json|jsonl|md|csv|tsv|xml|ya?ml|conf|ini|cfg|toml|env|sh|bash|zsh|py|php|js|mjs|cjs|ts|tsx|jsx|html?|css|c|h|cc|cpp|hpp|go|rs|java|rb|pl|lua|sql)$/i;

/** 工具输出/日志/配置/代码类产物在线预览；报告、截图、数据库、二进制仍下载。 */
export function isTextArtifact(path: string): boolean {
  const name = path.split("/").pop() || path;
  return TEXT_ARTIFACT_RE.test(name);
}

function formatSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

type ArtifactPreviewState = {
  path: string;
  text: string;
  size: number;
  truncated: boolean;
  loading: boolean;
  error: string;
};

export function ArtifactPanel({ sessionId, artifacts, onDownload }: {
  sessionId: string;
  artifacts: { path: string; size: number }[];
  onDownload: (path: string) => void;
}) {
  const [manifest, setManifest] = useState<ManifestEntry[]>([]);
  const [collapsed, setCollapsed] = useState<Set<string>>(() => new Set(["系统与数据"]));
  const [preview, setPreview] = useState<ArtifactPreviewState | null>(null);

  // 文本产物在线读取，不再先下载再看；二进制/报告仍走下载。
  const openPreview = (path: string) => {
    setPreview({
      path, text: "", size: 0, truncated: false, loading: true, error: "",
    });
    api.artifactText(sessionId, path)
      .then((data) => setPreview((current) => (
        current && current.path === path
          ? {
            path, text: data.text, size: data.size, truncated: data.truncated,
            loading: false, error: "",
          }
          : current
      )))
      .catch((error) => setPreview((current) => (
        current && current.path === path
          ? {
            ...current, loading: false,
            error: error instanceof Error ? error.message : String(error),
          }
          : current
      )));
  };
  const openArtifact = (path: string) => {
    if (isTextArtifact(path)) openPreview(path);
    else onDownload(path);
  };

  useEffect(() => {
    if (!preview) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setPreview(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [preview]);
  // manifest 是 shell 输出的权威 sidecar：拉不到（旧会话/空工作区）时降级纯路径分类
  useEffect(() => {
    let cancelled = false;
    api.artifactFile(sessionId, "artifacts/manifest.jsonl")
      .then((blob) => blob.text())
      .then((text) => { if (!cancelled) setManifest(parseManifest(text)); })
      .catch(() => { if (!cancelled) setManifest([]); });
    return () => { cancelled = true; };
  }, [sessionId]);
  const index = useMemo(() => buildArtifactIndex(manifest), [manifest]);
  const groups = useMemo(() => groupArtifacts(artifacts, index), [artifacts, index]);
  const toggle = (title: string) => {
    setCollapsed((current) => {
      const next = new Set(current);
      if (next.has(title)) next.delete(title);
      else next.add(title);
      return next;
    });
  };
  const totalCalls = groups.reduce(
    (sum, group) => sum + (group.kind === "calls" ? group.calls.length : 0), 0);
  return (
    <>
    <section className="report-card">
      <header>
        任务产物 <span>{artifacts.length}</span>
        {totalCalls ? <span className="ev-verified">{totalCalls} 次调用</span> : null}
      </header>
      <div className="artifact-groups">
        {groups.map((group) => {
          const title = group.kind === "calls" ? `${group.roleLabel} · ${group.calls.length} 次调用` : group.title;
          const isCollapsed = collapsed.has(title);
          return (
            <div key={title} className="art-group">
              <header>
                {group.kind === "calls" ? <span className="tt-badge">{group.role}</span> : null}
                <b>{title}</b>
                <button type="button" className="art-fold"
                  onClick={() => toggle(title)}
                  aria-label={isCollapsed ? "展开" : "折叠"}>
                  {isCollapsed ? <ChevronRight size={13} /> : <ChevronDown size={13} />}
                </button>
              </header>
              {!isCollapsed && group.kind === "calls" && group.calls.map((call) => (
                <div key={`${call.role}-${call.seq}`} className="art-call">
                  <header>
                    <span className="tt-badge">#{call.seq}</span>
                    <b title={call.command}>{call.command || "（命令未记录）"}</b>
                    {call.returncode != null && (
                      <span className={`tt-badge ${call.returncode === 0 ? "st-ok" : "st-err"}`}>
                        exit {call.returncode}
                      </span>
                    )}
                    {call.timedOut && <span className="tt-badge st-err">超时</span>}
                    <small>{formatTime(call.startedAt)}</small>
                  </header>
                  <div className="art-files">
                    {call.files.map((file) => (
                      <button key={file.path} type="button" className="art-file"
                        title={
                          isTextArtifact(file.path)
                            ? `在线查看 ${file.path}`
                            : `下载 ${file.path}`
                        }
                        onClick={() => openArtifact(file.path)}>
                        <b>{artifactFileLabel(file.path)}</b>
                        <small>{file.path}</small>
                        <em className="art-file-action">
                          {isTextArtifact(file.path)
                            ? <Eye size={11} />
                            : <Download size={11} />}
                          {formatSize(file.size)}
                        </em>
                      </button>
                    ))}
                  </div>
                </div>
              ))}
              {!isCollapsed && group.kind === "files" && group.files.map((file) => (
                <button key={file.path} type="button" className="art-file"
                  title={
                    isTextArtifact(file.path)
                      ? `在线查看 ${file.path}`
                      : `下载 ${file.path}`
                  }
                  onClick={() => openArtifact(file.path)}>
                  <b>{artifactFileLabel(file.path)}</b>
                  <small>{file.path}</small>
                  <em className="art-file-action">
                    {isTextArtifact(file.path)
                      ? <Eye size={11} />
                      : <Download size={11} />}
                    {formatSize(file.size)}
                  </em>
                </button>
              ))}
            </div>
          );
        })}
        {!groups.length && (
          <p className="mini muted">暂无产物文件；工具输出与截图落盘后在此显示。</p>
        )}
      </div>
    </section>
    {preview && (
      <div
        className="artifact-preview-backdrop"
        onClick={() => setPreview(null)}
      >
        <div
          className="artifact-preview"
          role="dialog"
          aria-modal="true"
          aria-label="产物预览"
          onClick={(event) => event.stopPropagation()}
        >
          <header>
            <div>
              <b>{artifactFileLabel(preview.path)}</b>
              <small>{preview.path}</small>
            </div>
            <div className="artifact-preview-actions">
              <span>{formatSize(preview.size)}</span>
              <button
                type="button"
                className="art-fold"
                onClick={() => setPreview(null)}
                aria-label="关闭预览"
              >
                <X size={14} />
              </button>
            </div>
          </header>
          <div className="artifact-preview-body">
            {preview.loading ? (
              <p className="mini muted">
                <LoaderCircle size={13} className="spin" /> 读取中…
              </p>
            ) : preview.error ? (
              <div className="artifact-preview-error">
                <p className="error-note">{preview.error}</p>
                <button
                  type="button"
                  className="quiet-button"
                  onClick={() => onDownload(preview.path)}
                >
                  <Download size={13} /> 下载文件
                </button>
              </div>
            ) : (
              <pre>{preview.text || "（空文件）"}</pre>
            )}
          </div>
          <footer>
            <span className="mini muted">
              {preview.truncated
                ? "仅显示前 200KB，完整内容请下载"
                : "文本预览"}
            </span>
            <button
              type="button"
              className="quiet-button"
              onClick={() => onDownload(preview.path)}
            >
              <Download size={13} /> 下载完整文件
            </button>
          </footer>
        </div>
      </div>
    )}
    </>
  );
}

/* ── 行动时间线（垂直时间线 / 列表双视图）── */

export type AttemptInput = {
  id?: string;
  action_type?: string;
  agent?: string;
  target?: string;
  status?: string;
  result_summary?: string;
  information_gain?: string;
  started_at?: string;
  completed_at?: string;
  evidence_ids?: string[];
};

export const ATTEMPT_STATUS_LABELS: Record<string, string> = {
  running: "进行中", success: "成功", failure: "失败", interrupted: "中断",
};

const ATTEMPT_DOT_COLORS: Record<string, string> = {
  running: "var(--recon)",
  success: "var(--orchestrator)",
  failure: "var(--accent)",
  interrupted: "var(--dim)",
};

function attemptDuration(start?: string, end?: string): string {
  if (!start || !end) return "—";
  const ms = new Date(end).getTime() - new Date(start).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "—";
  return ms < 1000 ? "<1s" : `${Math.round(ms / 1000)}s`;
}

export type TimelineEntry = AttemptInput & {
  key: string;
  duration: string;
  verifiedCount: number;
  failedCount: number;
};

/** 时间线数据整理：按开始时间升序排成叙事，桥接 evidence 验证状态。 */
export function timelineEntries(
  attempts: AttemptInput[],
  evidenceStatusById: Map<string, string>,
): TimelineEntry[] {
  return [...attempts]
    .sort((a, b) =>
      String(a.started_at || "").localeCompare(String(b.started_at || "")))
    .map((attempt, index) => {
      const statuses = (attempt.evidence_ids || [])
        .map((id) => evidenceStatusById.get(id) || "")
        .filter(Boolean);
      return {
        ...attempt,
        key: attempt.id || `tl-${index}`,
        duration: attemptDuration(attempt.started_at, attempt.completed_at),
        verifiedCount: statuses.filter((status) => status === "verified").length,
        failedCount: statuses.filter((status) => status === "failed").length,
      };
    });
}

export function TimelineCard({ attempts, evidenceRecords, live = false }: {
  attempts: AttemptInput[];
  evidenceRecords?: EvidenceRecordInput[];
  live?: boolean;
}) {
  const [view, setView] = useState<"timeline" | "list">("timeline");
  const statusById = useMemo(() => new Map(
    (evidenceRecords || [])
      .filter((record) => record.id)
      .map((record) => [record.id!, record.verification?.status || ""]),
  ), [evidenceRecords]);
  const entries = useMemo(
    () => timelineEntries(attempts, statusById),
    [attempts, statusById],
  );
  if (!attempts.length) return null;
  return (
    <section className="report-card">
      <header>
        行动时间线 <span>{attempts.length}</span>
        <span className="tl-view-toggle">
          <button type="button"
            className={`chip ${view === "timeline" ? "selected" : ""}`}
            onClick={() => setView("timeline")}>时间线</button>
          <button type="button"
            className={`chip ${view === "list" ? "selected" : ""}`}
            onClick={() => setView("list")}>列表</button>
        </span>
      </header>
      {view === "timeline"
        ? <TimelineList entries={entries} live={live} />
        : <AttemptTable entries={entries} />}
    </section>
  );
}

function AttemptTable({ entries }: { entries: TimelineEntry[] }) {
  return (
    <div className="superadmin-table-wrap">
      <table className="superadmin-table">
        <thead>
          <tr>
            <th>开始</th><th>动作</th><th>专家</th><th>目标</th>
            <th>状态</th><th>耗时</th><th>信息增益</th><th>验证</th><th>结果</th>
          </tr>
        </thead>
        <tbody>
          {[...entries].reverse().map((entry) => (
            <tr key={entry.key}>
              <td>{String(entry.started_at || "").slice(11, 19) || "—"}</td>
              <td><code>{entry.action_type || "—"}</code></td>
              <td>{entry.agent || "—"}</td>
              <td>{entry.target || "—"}</td>
              <td>{ATTEMPT_STATUS_LABELS[entry.status || ""] || entry.status || "—"}</td>
              <td>{entry.duration}</td>
              <td>{entry.information_gain || "—"}</td>
              <td>
                {entry.verifiedCount > 0
                  ? <span className="tt-badge st-ok">已验证 ×{entry.verifiedCount}</span>
                  : entry.failedCount > 0
                    ? <span className="tt-badge st-err">失败 ×{entry.failedCount}</span>
                    : "—"}
              </td>
              <td>{(entry.result_summary || "").slice(0, 80) || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {!entries.length && <p className="empty-note">暂无行动记录。</p>}
    </div>
  );
}

/* 垂直时间线：CSS 脊线 + SVG 状态节点；运行中任务的最后一条带脉冲动画 */
function TimelineList({ entries, live }: { entries: TimelineEntry[]; live: boolean }) {
  return (
    <div className="tl-list">
      {entries.map((entry, index) => {
        const status = String(entry.status || "");
        const dotColor = ATTEMPT_DOT_COLORS[status] || "var(--dim)";
        const isLast = index === entries.length - 1;
        return (
          <div key={entry.key} className={`tl-row ${isLast && live ? "live" : ""}`}>
            <span className="tl-gutter" aria-hidden="true">
              <svg viewBox="0 0 16 16" width={15} height={15}>
                <circle cx={8} cy={8} r={4.2} fill={dotColor} />
                {isLast && live && (
                  <circle className="tl-pulse" cx={8} cy={8} r={7.5} fill="none"
                    stroke={dotColor} strokeWidth={1.4} />
                )}
              </svg>
            </span>
            <div className="tl-card">
              <div className="tl-head">
                <span className="tl-time">{String(entry.started_at || "").slice(11, 19) || "—"}</span>
                <code>{entry.action_type || "—"}</code>
                <b title={entry.agent}>{entry.agent || "—"}</b>
                <small className="tl-target" title={entry.target}>{entry.target || "—"}</small>
                <span className="tt-badge">{ATTEMPT_STATUS_LABELS[status] || status || "—"}</span>
                <span className="tt-badge">{entry.duration}</span>
                {entry.information_gain ? (
                  <span className="tt-badge st-ok" title="信息增益">{entry.information_gain}</span>
                ) : null}
                {entry.verifiedCount > 0 && (
                  <span className="tt-badge st-ok">已验证 ×{entry.verifiedCount}</span>
                )}
                {entry.failedCount > 0 && (
                  <span className="tt-badge st-err">验证失败 ×{entry.failedCount}</span>
                )}
              </div>
              {entry.result_summary ? (
                <details className="tl-detail">
                  <summary>结果摘要</summary>
                  <pre className="tl-summary">{entry.result_summary}</pre>
                </details>
              ) : null}
            </div>
          </div>
        );
      })}
      {!entries.length && <p className="mini muted">暂无行动记录。</p>}
    </div>
  );
}
