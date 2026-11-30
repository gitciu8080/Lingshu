/* 资产测绘数据层与交互组件：主机聚合画像 + 缩放拓扑 + 分布统计 + 导出。
   参考：Goby 交互式拓扑（滚轮缩放 / 拖拽平移 / 节点点击）、FOFA Stats 端口分布
   统计与主机聚合画像、ARL 资产卡片。数据源 /api/session/{id}/intel 的
   assets / endpoints / observers / evidence_records，不需要后端改动。 */
import { memo, useEffect, useMemo, useRef, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { Home, Minus, Plus, RotateCcw, X } from "lucide-react";

/* ── 结构化输入类型（与 IntelViews.SessionIntel 结构兼容，解耦避免循环依赖） ── */

export type AssetRecord = {
  id?: string;
  host?: string;
  port?: number | null;
  service?: string;
  source?: string;
  confidence?: number;
  evidence_ids?: string[];
  first_seen?: string;
  last_seen?: string;
};
export type AssetEndpoint = {
  id?: string;
  host?: string;
  port?: number | null;
  scheme?: string;
  path?: string;
  method?: string;
  status?: number | null;
  title?: string;
  source?: string;
  evidence_ids?: string[];
};
export type AssetObserver = {
  ip?: string;
  role?: string;
  evidence?: string;
  source?: string;
  first_seen?: string;
  last_seen?: string;
};
export type AssetEvidence = {
  id?: string;
  source?: string;
  kind?: string;
  summary?: string;
  created_at?: string;
};
export type AssetIntelInput = {
  target?: string;
  assets?: AssetRecord[];
  endpoints?: AssetEndpoint[];
  observers?: AssetObserver[];
  evidence_records?: AssetEvidence[];
};

/* ── 聚合与分布 ── */

export type HostAggregate = {
  host: string;
  ports: AssetRecord[];
  endpointCount: number;
  evidenceIds: string[];
  firstSeen: string;
  lastSeen: string;
  serviceSummary: string;
};

function shortService(service?: string): string {
  const text = String(service || "").trim();
  return text ? text.split(/\s+/)[0] : "unknown";
}

function earlierTime(a?: string, b?: string): string {
  if (!a) return b || "";
  if (!b) return a;
  const ta = Date.parse(a), tb = Date.parse(b);
  if (Number.isFinite(ta) && Number.isFinite(tb)) return ta <= tb ? a : b;
  return a <= b ? a : b;
}
function laterTime(a?: string, b?: string): string {
  if (!a) return b || "";
  if (!b) return a;
  const ta = Date.parse(a), tb = Date.parse(b);
  if (Number.isFinite(ta) && Number.isFinite(tb)) return ta >= tb ? a : b;
  return a >= b ? a : b;
}

/** 按 host 聚合资产记录 → 主机画像（端口列表 / 端点数 / 证据并集 / 首末次见）。 */
export function aggregateHosts(intel: AssetIntelInput): HostAggregate[] {
  const byHost = new Map<string, HostAggregate>();
  for (const asset of intel.assets || []) {
    const host = String(asset.host || "未知主机");
    let entry = byHost.get(host);
    if (!entry) {
      entry = {
        host, ports: [], endpointCount: 0, evidenceIds: [],
        firstSeen: "", lastSeen: "", serviceSummary: "",
      };
      byHost.set(host, entry);
    }
    entry.ports.push(asset);
    if (asset.evidence_ids?.length) entry.evidenceIds.push(...asset.evidence_ids);
    entry.firstSeen = earlierTime(entry.firstSeen, asset.first_seen);
    entry.lastSeen = laterTime(entry.lastSeen, asset.last_seen);
  }
  const endpointCounts = new Map<string, number>();
  for (const endpoint of intel.endpoints || []) {
    const host = String(endpoint.host || "");
    if (!host) continue;
    endpointCounts.set(host, (endpointCounts.get(host) || 0) + 1);
  }
  for (const entry of byHost.values()) {
    entry.endpointCount = endpointCounts.get(entry.host) || 0;
    entry.evidenceIds = [...new Set(entry.evidenceIds)];
    entry.ports.sort((a, b) => (a.port ?? -1) - (b.port ?? -1));
    const shown = entry.ports.slice(0, 4)
      .map((asset) => `${asset.port != null ? asset.port : "—"} ${shortService(asset.service)}`);
    entry.serviceSummary = shown.join(" · ")
      + (entry.ports.length > 4 ? ` · +${entry.ports.length - 4}` : "");
  }
  return [...byHost.values()].sort((a, b) => a.host.localeCompare(b.host));
}

function topDistribution(
  records: AssetRecord[],
  keyOf: (asset: AssetRecord) => string,
  limit: number,
): { key: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const record of records) {
    const key = keyOf(record);
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  return [...counts.entries()]
    .map(([key, count]) => ({ key, count }))
    .sort((a, b) => b.count - a.count || a.key.localeCompare(b.key))
    .slice(0, limit);
}

/** 端口分布（FOFA Stats 风格）：开放最多的端口 TOP N。 */
export function topPortDistribution(
  intel: AssetIntelInput, limit = 8,
): { key: string; count: number }[] {
  return topDistribution(intel.assets || [], (asset) =>
    asset.port != null ? String(asset.port) : "未知", limit);
}

/** 服务分布：按服务首词（http / ssh / unknown…）聚合的 TOP N。 */
export function topServiceDistribution(
  intel: AssetIntelInput, limit = 8,
): { key: string; count: number }[] {
  return topDistribution(intel.assets || [], (asset) =>
    shortService(asset.service), limit);
}

/* ── 拓扑构建 ── */

/** 分组键：IPv4 → /24 网段；域名 → 末两段（自 IntelViews 迁入）。 */
export function groupKey(host: string): string {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    const parts = host.split(".");
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }
  const parts = host.split(".");
  return parts.length > 2 ? parts.slice(-2).join(".") : host;
}

export type TopoNode = {
  id: string;
  type: "root" | "group" | "host" | "more";
  label: string;
  sub: string;
  host?: HostAggregate;
  groupHosts?: HostAggregate[];
  groupKey?: string;
};
export type TopoTree = {
  root: TopoNode;
  groups: { node: TopoNode; hosts: TopoNode[]; hidden: number }[];
};

/** 拓扑：目标 → 分组（groupKey，cap）→ 主机叶（cap/组 +「+N 更多」）。 */
export function toTopology(
  intel: AssetIntelInput,
  { groupCap = 12, hostCap = 8 }: { groupCap?: number; hostCap?: number } = {},
): TopoTree {
  const hosts = aggregateHosts(intel);
  const byGroup = new Map<string, HostAggregate[]>();
  for (const host of hosts) {
    const key = groupKey(host.host);
    if (!byGroup.has(key)) byGroup.set(key, []);
    byGroup.get(key)!.push(host);
  }
  const groupEntries = [...byGroup.entries()]
    .sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]));
  const groups = groupEntries.slice(0, groupCap).map(([key, hostList]) => ({
    node: {
      id: `grp:${key}`,
      type: "group" as const,
      label: key,
      sub: `${hostList.length} 主机`,
      groupHosts: hostList,
      groupKey: key,
    },
    hosts: hostList.slice(0, hostCap).map((host) => ({
      id: `host:${host.host}`,
      type: "host" as const,
      label: host.host,
      sub: host.serviceSummary,
      host,
      groupKey: key,
    })),
    hidden: Math.max(0, hostList.length - hostCap),
  }));
  return {
    root: {
      id: "topo-root",
      type: "root",
      label: "攻击目标",
      sub: String(intel.target || "—"),
      groupHosts: hosts,
    },
    groups,
  };
}

/* ── 详情载荷与导出 ── */

export type AssetDetail =
  | { kind: "host"; host: HostAggregate; endpoints: AssetEndpoint[]; evidences: AssetEvidence[] }
  | { kind: "group"; title: string; hosts: HostAggregate[] };

export function resolveHostDetail(
  intel: AssetIntelInput, host: HostAggregate,
): Extract<AssetDetail, { kind: "host" }> {
  const evidenceById = new Map(
    (intel.evidence_records || []).filter((evidence) => evidence.id)
      .map((evidence) => [evidence.id!, evidence]),
  );
  return {
    kind: "host",
    host,
    endpoints: (intel.endpoints || []).filter((endpoint) =>
      String(endpoint.host || "") === host.host),
    evidences: host.evidenceIds
      .map((id) => evidenceById.get(id))
      .filter((evidence): evidence is AssetEvidence => Boolean(evidence)),
  };
}

function csvCell(value: unknown): string {
  const text = String(value ?? "");
  return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

/** 资产 CSV 导出（带 BOM，Excel 中文可读）。 */
export function exportMappingCsv(intel: AssetIntelInput): string {
  const rows: string[][] = [
    ["host", "port", "service", "source", "confidence", "first_seen", "last_seen"],
    ...(intel.assets || []).map((asset) => [
      asset.host ?? "", asset.port ?? "", asset.service ?? "",
      asset.source ?? "", asset.confidence ?? "",
      asset.first_seen ?? "", asset.last_seen ?? "",
    ].map(csvCell)),
  ];
  return `\uFEFF${rows.map((row) => row.join(",")).join("\n")}`;
}

/** 测绘全量 JSON 导出（资产/端点/观测对象）。 */
export function buildMappingJson(intel: AssetIntelInput): string {
  return JSON.stringify({
    target: intel.target || "",
    exported_at: new Date().toISOString(),
    assets: intel.assets || [],
    endpoints: intel.endpoints || [],
    observers: intel.observers || [],
  }, null, 2);
}

/* ── Markdown 渲染（与 ThreatModel 同构） ── */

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

/* ── 交互拓扑（Goby 式：滚轮缩放 / 拖拽平移 / 节点点击） ── */

const NODE_W = 200;
const NODE_H = 48;
const HOST_STEP = 52;
const GRAPH_W = 840;
const K_MIN = 0.4;
const K_MAX = 4;

type View = { k: number; x: number; y: number };

export function AssetTopology({ intel, onSelect }: {
  intel: AssetIntelInput;
  onSelect: (detail: AssetDetail) => void;
}) {
  const tree = useMemo(() => toTopology(intel), [intel]);
  const [view, setView] = useState<View>({ k: 1, x: 0, y: 0 });
  const svgRef = useRef<SVGSVGElement>(null);
  const dragRef = useRef<{
    pointerId: number; downX: number; downY: number;
    originX: number; originY: number;
    startVbX: number; startVbY: number; moved: boolean;
  } | null>(null);

  // 布局：目标 → 分组 → 主机（与威胁导图同款三列布局）；viewBox 高度随数据变化
  const layout = useMemo(() => {
    const nodes: { node: TopoNode; x: number; y: number }[] = [];
    const edges: { from: { x: number; y: number }; to: { x: number; y: number } }[] = [];
    let cursor = 40;
    const groupPositions: { x: number; y: number }[] = [];
    for (const group of tree.groups) {
      const leaves: TopoNode[] = [...group.hosts];
      if (group.hidden) {
        leaves.push({
          id: `${group.node.id}:more`, type: "more",
          label: `+${group.hidden} 更多`, sub: "点击查看该组全部主机",
          groupHosts: group.node.groupHosts, groupKey: group.node.groupKey,
        });
      }
      const span = Math.max(NODE_H + 16, leaves.length * HOST_STEP);
      const groupPos = { x: 330, y: cursor + span / 2 };
      groupPositions.push(groupPos);
      leaves.forEach((leaf, index) => {
        const pos = { x: 620, y: cursor + index * HOST_STEP + HOST_STEP / 2 };
        nodes.push({ node: leaf, ...pos });
        edges.push({ from: groupPos, to: pos });
      });
      cursor += span + 18;
    }
    const height = Math.max(320, cursor + 30);
    const rootPos = { x: 40, y: height / 2 };
    tree.groups.forEach((_, index) => {
      edges.push({ from: rootPos, to: groupPositions[index] });
    });
    return {
      all: [
        { node: tree.root, x: rootPos.x, y: rootPos.y },
        ...tree.groups.map((group, index) => ({ node: group.node, ...groupPositions[index] })),
        ...nodes,
      ],
      edges,
      height,
    };
  }, [tree]);

  const vbHRef = useRef(layout.height);
  vbHRef.current = layout.height;

  // clientX/Y → viewBox 坐标（meet 模式有 letterbox，需按缩放与偏移换算）
  const svgPoint = (event: { clientX: number; clientY: number }) => {
    const svg = svgRef.current;
    if (!svg) return null;
    const rect = svg.getBoundingClientRect();
    if (!rect.width || !rect.height) return null;
    const vbH = vbHRef.current;
    const scale = Math.min(rect.width / GRAPH_W, rect.height / vbH);
    const offsetX = (rect.width - GRAPH_W * scale) / 2;
    const offsetY = (rect.height - vbH * scale) / 2;
    return {
      x: (event.clientX - rect.left - offsetX) / scale,
      y: (event.clientY - rect.top - offsetY) / scale,
      scale,
    };
  };

  // React 的 onWheel 挂在根节点且为 passive，preventDefault 无效——原生监听
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const point = svgPoint(event);
      if (!point) return;
      setView((current) => {
        const factor = event.deltaY < 0 ? 1.15 : 1 / 1.15;
        const k = Math.min(K_MAX, Math.max(K_MIN, current.k * factor));
        const ratio = k / current.k;
        return {
          k,
          x: point.x - (point.x - current.x) * ratio,
          y: point.y - (point.y - current.y) * ratio,
        };
      });
    };
    svg.addEventListener("wheel", onWheel, { passive: false });
    return () => svg.removeEventListener("wheel", onWheel);
  }, []);

  const zoomAt = (factor: number) => {
    setView((current) => {
      const k = Math.min(K_MAX, Math.max(K_MIN, current.k * factor));
      const ratio = k / current.k;
      const centerX = GRAPH_W / 2;
      const centerY = vbHRef.current / 2;
      return {
        k,
        x: centerX - (centerX - current.x) * ratio,
        y: centerY - (centerY - current.y) * ratio,
      };
    });
  };
  const reset = () => setView({ k: 1, x: 0, y: 0 });

  const onPointerDown = (event: React.PointerEvent<SVGSVGElement>) => {
    const point = svgPoint(event);
    dragRef.current = {
      pointerId: event.pointerId,
      downX: event.clientX, downY: event.clientY,
      originX: view.x, originY: view.y,
      startVbX: point?.x ?? 0, startVbY: point?.y ?? 0,
      moved: false,
    };
    try {
      event.currentTarget.setPointerCapture(event.pointerId);
    } catch { /* 指针可能已释放；拖拽状态仍可用 */ }
  };
  const onPointerMove = (event: React.PointerEvent<SVGSVGElement>) => {
    const drag = dragRef.current;
    if (!drag) return;
    const dx = event.clientX - drag.downX;
    const dy = event.clientY - drag.downY;
    if (Math.abs(dx) + Math.abs(dy) > 5) drag.moved = true;
    if (!drag.moved) return;
    const point = svgPoint(event);
    if (!point) return;
    // 平移量 = 指针在 viewBox 里的位移（同一参考系，与缩放系数无关）
    setView((current) => ({
      ...current,
      x: drag.originX + (point.x - drag.startVbX),
      y: drag.originY + (point.y - drag.startVbY),
    }));
  };
  const endDrag = () => {
    // click 在 pointerup 之后触发，延迟清理让节点点击能读到 moved 状态
    window.setTimeout(() => { dragRef.current = null; }, 0);
  };

  return (
    <section className="dash-card dash-wide">
      <header>资产拓扑 <span className="dash-note">滚轮缩放 · 拖拽平移 · 点击节点查看主机画像（分组按网段/域名聚合）</span></header>
      <div className="graph-canvas topo-canvas">
        <div className="topo-controls">
          <button type="button" title="放大" onClick={() => zoomAt(1.2)}><Plus size={13} /></button>
          <button type="button" title="缩小" onClick={() => zoomAt(1 / 1.2)}><Minus size={13} /></button>
          <button type="button" title="重置视图" onClick={reset}><RotateCcw size={13} /></button>
          <span className="topo-zoom">{Math.round(view.k * 100)}%</span>
        </div>
        <svg
          ref={svgRef}
          viewBox={`0 0 ${GRAPH_W} ${layout.height}`}
          className="graph-svg topo-svg"
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={endDrag}
          onPointerCancel={endDrag}
        >
          <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
            {layout.edges.map((edge, index) => {
              const x1 = edge.from.x + NODE_W, y1 = edge.from.y;
              const x2 = edge.to.x - 6, y2 = edge.to.y;
              return <path key={index}
                d={`M ${x1} ${y1} C ${x1 + 70} ${y1}, ${x2 - 70} ${y2}, ${x2} ${y2}`}
                fill="none" stroke="var(--line)" strokeWidth={1.5} opacity={0.8} />;
            })}
            {layout.all.map((entry) => (
              <g key={entry.node.id}
                transform={`translate(${entry.x}, ${entry.y - NODE_H / 2})`}
                className={`graph-node ${entry.node.type} ${entry.node.type !== "root" ? "clickable" : ""}`}
                onClick={() => {
                  if (dragRef.current?.moved) return;
                  if (entry.node.type === "host" && entry.node.host) {
                    onSelect(resolveHostDetail(intel, entry.node.host));
                  } else if (entry.node.type === "group" || entry.node.type === "more") {
                    onSelect({ kind: "group", title: entry.node.label, hosts: entry.node.groupHosts || [] });
                  }
                }}>
                <title>{`${entry.node.label}${entry.node.sub ? ` — ${entry.node.sub}` : ""}`}</title>
                <rect width={NODE_W} height={NODE_H} rx={7} />
                <text x={12} y={21}>{entry.node.label.slice(0, 24)}</text>
                <text x={12} y={38} className="node-sub">{entry.node.sub.slice(0, 30)}</text>
              </g>
            ))}
          </g>
        </svg>
      </div>
    </section>
  );
}

/* ── 主机卡片 / 表格 ── */

function formatTime(value?: string): string {
  return String(value || "").slice(0, 16).replace("T", " ");
}

export function HostCards({ hosts, view, onSelect }: {
  hosts: HostAggregate[];
  view: "cards" | "table";
  onSelect: (host: HostAggregate) => void;
}) {
  if (view === "table") {
    return (
      <section className="dash-card dash-wide">
        <header>主机台账 <span className="dash-note">按主机聚合的资产视图（点击行查看画像）</span></header>
        <table className="asset-table">
          <thead><tr>
            <th>主机</th><th>端口数</th><th>服务</th><th>端点数</th><th>证据</th>
            <th>首次发现</th><th>最近活动</th>
          </tr></thead>
          <tbody>
            {hosts.map((host) => (
              <tr key={host.host} onClick={() => onSelect(host)} className="host-table-row">
                <td><b>{host.host}</b></td>
                <td>{host.ports.length}</td>
                <td className="mini">{host.serviceSummary}</td>
                <td>{host.endpointCount}</td>
                <td>{host.evidenceIds.length}</td>
                <td className="mini">{formatTime(host.firstSeen)}</td>
                <td className="mini">{formatTime(host.lastSeen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!hosts.length && <p className="empty-note">该筛选下无主机。</p>}
      </section>
    );
  }
  return (
    <section className="dash-card dash-wide">
      <header>主机画像 <span className="dash-note">按主机聚合（端口 chips / 端点数 / 证据 / 最近活动），点击查看详情</span></header>
      <div className="host-cards">
        {hosts.map((host) => (
          <button key={host.host} type="button" className="host-card"
            onClick={() => onSelect(host)}>
            <b>{host.host}</b>
            <div className="host-card-ports">
              {host.ports.slice(0, 6).map((asset, index) => (
                <span key={`${asset.port}-${index}`} className="tt-badge">
                  {asset.port != null ? asset.port : "—"} {shortService(asset.service)}
                </span>
              ))}
              {host.ports.length > 6 && (
                <span className="tt-badge">+{host.ports.length - 6}</span>
              )}
            </div>
            <small>
              {host.endpointCount} 端点 · {host.evidenceIds.length} 证据 · 最近 {formatTime(host.lastSeen) || "—"}
            </small>
          </button>
        ))}
        {!hosts.length && <p className="empty-note">该筛选下无主机。</p>}
      </div>
    </section>
  );
}

/* ── 详情弹窗 ── */

export function AssetDetailDialog({ detail, onClose }: {
  detail: AssetDetail | null;
  onClose: () => void;
}) {
  return (
    <Dialog.Root open={!!detail} onOpenChange={(open) => !open && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="overlay" />
        <Dialog.Content className="modal threat-detail-modal">
          <header className="mission-context-header">
            <div>
              <Dialog.Title>{detail?.kind === "host" ? `主机画像 · ${detail.host.host}` : detail?.title || "资产详情"}</Dialog.Title>
              <Dialog.Description>
                {detail?.kind === "host"
                  ? `${detail.host.ports.length} 端口 · ${detail.endpoints.length} 端点 · ${detail.evidences.length} 证据`
                  : detail ? `${detail.hosts.length} 台主机 · 分组 ${detail.title}` : ""}
              </Dialog.Description>
            </div>
            <Dialog.Close className="icon-button" aria-label="关闭资产详情">
              <X size={17} />
            </Dialog.Close>
          </header>
          <div className="threat-detail-body">
            {detail?.kind === "host" && <HostDetailBody detail={detail} />}
            {detail?.kind === "group" && <GroupDetailBody detail={detail} />}
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function HostDetailBody({ detail }: { detail: Extract<AssetDetail, { kind: "host" }> }) {
  const { host, endpoints, evidences } = detail;
  return (
    <>
      <section className="td-section">
        <h3>开放端口 <span className="mini muted">（{host.ports.length}）</span></h3>
        <div className="host-card-ports">
          {host.ports.map((asset, index) => (
            <span key={`${asset.port}-${index}`} className="host-port-chip"
              title={`来源 ${asset.source || "—"} · 置信度 ${Math.round((asset.confidence || 0) * 100)}%${asset.first_seen ? ` · 首次 ${formatTime(asset.first_seen)}` : ""}`}>
              <b>{asset.port != null ? asset.port : "—"}</b>
              {shortService(asset.service)}
            </span>
          ))}
          {!host.ports.length && <p className="mini muted">无端口记录。</p>}
        </div>
      </section>
      <section className="td-section">
        <h3>Web 端点 <span className="mini muted">（{endpoints.length}）</span></h3>
        {endpoints.length ? (
          <table className="dash-table plain">
            <thead><tr><th>方法</th><th>路径</th><th>状态</th><th>标题</th></tr></thead>
            <tbody>
              {endpoints.map((endpoint) => (
                <tr key={endpoint.id}>
                  <td><code>{endpoint.method || "—"}</code></td>
                  <td><code>{endpoint.path || "/"}</code></td>
                  <td>{endpoint.status ?? "—"}</td>
                  <td>{endpoint.title || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <p className="mini muted">该主机暂无登记的 Web 端点。</p>}
      </section>
      <section className="td-section">
        <h3>证据 <span className="mini muted">（{evidences.length}）</span></h3>
        {evidences.length ? evidences.map((evidence) => (
          <details key={evidence.id} className="td-evidence">
            <summary>
              <code>{evidence.id}</code>
              <span>{evidence.source || "—"}</span>
              <i>{evidence.kind || "—"}</i>
            </summary>
            <div className="td-report agent-body">
              <MarkdownContent>{evidence.summary || "（无摘要）"}</MarkdownContent>
            </div>
          </details>
        )) : <p className="mini muted">该主机暂无登记的证据引用。</p>}
      </section>
    </>
  );
}

function GroupDetailBody({ detail }: { detail: Extract<AssetDetail, { kind: "group" }> }) {
  const { hosts } = detail;
  const totalPorts = hosts.reduce((sum, host) => sum + host.ports.length, 0);
  const services = new Map<string, number>();
  hosts.forEach((host) => host.ports.forEach((asset) => {
    const key = shortService(asset.service);
    services.set(key, (services.get(key) || 0) + 1);
  }));
  return (
    <>
      <section className="td-section">
        <h3>子主机 <span className="mini muted">（{hosts.length} · {totalPorts} 端口）</span></h3>
        {hosts.map((host) => (
          <div key={host.host} className="td-line">
            <Home size={13} />
            <b>{host.host}</b>
            <small>{host.serviceSummary}</small>
          </div>
        ))}
        {!hosts.length && <p className="mini muted">该分组暂无主机。</p>}
      </section>
      <section className="td-section">
        <h3>服务构成</h3>
        <div className="host-card-ports">
          {[...services.entries()].sort((a, b) => b[1] - a[1]).map(([key, count]) => (
            <span key={key} className="host-port-chip"><b>{key}</b> ×{count}</span>
          ))}
        </div>
      </section>
    </>
  );
}
