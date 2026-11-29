/* 灵枢情报视图：导航栏 / 仪表板 / 资产管理 / 威胁建模 / 资产测绘。
   数据源：/api/dashboard 与 /api/session/{id}/intel；图表全部内联 SVG。 */
import { useEffect, useMemo, useRef, useState } from "react";
import { Activity, ChevronLeft, ChevronRight, Crosshair, Database, FileText, Gauge, LayoutDashboard, LogOut, Menu, Moon, Network, Radar, RadioTower, Search, Settings, ShieldAlert, Sparkles, Sun, Target, TrendingUp, UserCog, Wrench } from "lucide-react";
import { api, Session, stream } from "./api";
import lightLogo from "./logo2.png";
import darkLogo from "./logored.png";

export type IntelView =
  | "console" | "dashboard" | "assets" | "threats" | "mapping" | "c2"
  | "reports" | "agent_settings" | "settings" | "tooling" | "knowledge";

/* 会话状态灯判定：与控制台 SessionRow 同一口径（运行中 > 成败 > 中性），
   两侧共用 .session-row>i.live/.success/.fail 样式。 */
export function sessionLightClass(
  s: Pick<Session, "is_live" | "success">,
): string {
  if (s.is_live) return "live";
  if (s.success === true) return "success";
  if (s.success === false) return "fail";
  return "";
}

/* ── 导航栏 ── */

const NAV_ITEMS: { id: IntelView; label: string; icon: typeof Gauge }[] = [
  { id: "dashboard", label: "仪表板", icon: LayoutDashboard },
  { id: "console", label: "控制台", icon: Crosshair },
  { id: "assets", label: "资产管理", icon: Database },
  { id: "threats", label: "威胁建模", icon: ShieldAlert },
  { id: "mapping", label: "资产测绘", icon: Network },
  { id: "c2", label: "C2 作战台", icon: RadioTower },
  { id: "reports", label: "发现与报告", icon: FileText },
  { id: "agent_settings", label: "Agent 设置", icon: UserCog },
  { id: "settings", label: "用户与系统设置", icon: Settings },
  { id: "tooling", label: "系统工具状态", icon: Wrench },
  { id: "knowledge", label: "本地知识库", icon: Database },
];

export function NavRail({ view, onChange, onLogout, theme, onToggleTheme,
}: {
  view: IntelView; onChange: (v: IntelView) => void;
  onLogout: () => void;
  theme: string; onToggleTheme: () => void;
}) {
  const [open, setOpen] = useState(() =>
    typeof window === "undefined" ? true : window.innerWidth > 760);
  const isMobile = () => window.innerWidth <= 760;
  const pick = (id: IntelView) => {
    onChange(id);
    if (isMobile()) setOpen(false);
  };
  return (
    <>
      <button className="nav-mobile-toggle" onClick={() => setOpen(true)}
        aria-label="打开导航菜单">
        <Menu size={18} />
      </button>
      {open && <button className="nav-scrim" aria-label="关闭导航菜单"
        onClick={() => setOpen(false)} />}
      <aside className={`nav-rail ${open ? "open" : ""}`}>
      <div className="nav-rail-head">
        <div className="brand nav-brand">
          <span className="brand-logo nav-mark">
            <img className="theme-logo-light" src={lightLogo} alt="灵枢" />
            <img className="theme-logo-dark" src={darkLogo} alt="灵枢" />
          </span>
          <div className="nav-label">
            <b>灵枢</b>
            <small>Lingshu Console</small>
          </div>
        </div>
        <button
          className="nav-collapse"
          onClick={() => setOpen(!open)}
          aria-label={open ? "收起导航" : "展开导航"}
        >
          {open ? <ChevronLeft size={14} /> : <ChevronRight size={14} />}
        </button>
      </div>
      <nav>
        {NAV_ITEMS.map((item) => (
          <button
            key={item.id}
            className={view === item.id ? "active" : ""}
            onClick={() => pick(item.id)}
            title={item.label}
          >
            <item.icon size={16} />
            <span className="nav-label">{item.label}</span>
          </button>
        ))}
      </nav>
      <footer className="nav-footer">
        <button onClick={onToggleTheme} title="切换显示样式">
          {theme === "light" ? <Moon size={16} /> : theme === "dark" ? (
            <Sparkles size={16} />) : (<Sun size={16} />)}
          <span className="nav-label">主题切换</span>
        </button>
        <button className="nav-logout" onClick={onLogout} title="退出登录">
          <LogOut size={16} />
          <span className="nav-label">退出登录</span>
        </button>
      </footer>
      </aside>
    </>
  );
}

function SessionListPanel({ sessions, activeId, onSelect }: {
  sessions: Session[]; activeId: string; onSelect: (id: string) => void;
}) {
  const [search, setSearch] = useState("");
  const shown = sessions.filter((s) =>
    !search || `${s.title || ""} ${s.target || ""}`.toLowerCase()
      .includes(search.toLowerCase()));
  return (
    <aside className="session-list-panel">
      <div className="session-search">
        <Search size={14} />
        <input value={search} onChange={(e) => setSearch(e.target.value)}
          placeholder="搜索目标或会话" />
      </div>
      <div className="session-list">
        {shown.length ? shown.map((s) => (
          <button key={s.id}
            className={`session-row ${s.id === activeId ? "selected" : ""}`}
            onClick={() => onSelect(s.id)}>
            <i className={sessionLightClass(s)} />
            <div>
              <b>{(s.title || s.id).slice(0, 30)}</b>
              <small>{String(s.target || "—").slice(-26)}</small>
            </div>
          </button>
        )) : <p className="session-count">无匹配任务</p>}
      </div>
    </aside>
  );
}

/* ── 情报数据加载 ── */

export type SessionIntel = {
  session_id: string; target: string; goal: string; mission_mode: string;
  phase: string; success: boolean | null; flag: string | null;
  assets: { id: string; host: string; port: number | null; service: string;
            source: string; confidence: number; first_seen: string;
            last_seen: string; evidence_ids: string[] }[];
  endpoints?: { id: string; host: string; port: number | null; scheme?: string;
    path: string; method: string; status?: number | null; title?: string;
    params?: string[]; source?: string; evidence_ids?: string[] }[];
  observers?: { ip: string; role?: string; evidence?: string; source?: string;
    first_seen?: string; last_seen?: string }[];
  attempts?: { id: string; action_type: string; agent: string; target: string;
    status: string; information_gain?: string; result_summary?: string;
    started_at?: string; completed_at?: string }[];
  containment_approved?: boolean;
  containment_actions?: { kind: string; target: string; command: string;
    rollback?: string; reversible?: boolean;
    result?: { returncode?: number | null } }[];
  attack_chain: { objective?: string; report?: string; service?: string;
                  cve?: string; timestamp?: string }[];
  hypotheses: { id?: string; statement?: string; status?: string;
                confidence?: number }[];
  findings: { source?: string; report?: string }[];
  iocs: { id: string; content: string }[];
  verdicts: { id: string; content: string }[];
  evidence_records: { id: string; source: string; kind: string;
    summary: string; category: string; confidence: number;
    created_at: string;
    verification?: { status?: string } | null }[];
};

function useSessionIntel(sessionId: string, tick = 0) {
  const [intel, setIntel] = useState<SessionIntel | null>(null);
  const [loading, setLoading] = useState(false);
  useEffect(() => {
    if (!sessionId) { setIntel(null); return; }
    let cancelled = false;
    setLoading(true);
    api.sessionIntel(sessionId)
      .then((data) => { if (!cancelled) setIntel(data); })
      .catch(() => { if (!cancelled) setIntel(null); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [sessionId, tick]);
  return { intel, loading };
}

function ViewHeader({ title, sub, extra }: {
  title: string; sub: string; extra?: React.ReactNode;
}) {
  return (
    <header className="page-head">
      <div>
        <h1>{title}</h1>
        <small>{sub}</small>
      </div>
      {extra && <div className="page-head-extra">{extra}</div>}
    </header>
  );
}

function EmptyHint({ text }: { text: string }) {
  return <div className="page-empty"><ShieldAlert size={30} /><p>{text}</p></div>;
}

/* ── 仪表板 ── */

type DashboardData = {
  total: number;
  by_status: Record<string, number>;
  by_mode: Record<string, number>;
  by_mission: Record<string, number>;
  idle_outcomes: Record<string, number>;
  settled_completed: number;
  recent: { id: string; title: string; target: string; status: string;
            created_at: string; run_mode: string;
            phase?: string; success?: boolean | null }[];
  assets_total: number; mlps_verdicts: number;
  success_rate: number | null;
  token_usage: { total_tokens?: number | null; calls?: number | null };
};

function Donut({ data }: {
  data: { label: string; value: number; color: string }[];
}) {
  const total = data.reduce((sum, d) => sum + d.value, 0) || 1;
  const radius = 52, stroke = 16, cx = 64, cy = 64;
  let offset = 0;
  return (
    <svg viewBox="0 0 128 128" className="chart-donut">
      {total > 0 && data.map((d) => {
        const frac = d.value / total;
        const dash = frac * 2 * Math.PI * radius;
        const el = (
          <circle key={d.label} cx={cx} cy={cy} r={radius} fill="none"
            stroke={d.color} strokeWidth={d.value ? stroke : 0}
            strokeDasharray={`${dash} ${2 * Math.PI * radius - dash}`}
            strokeDashoffset={-offset * 2 * Math.PI * radius}
            transform={`rotate(-90 ${cx} ${cy})`}>
            <title>{`${d.label}: ${d.value}`}</title>
          </circle>
        );
        offset += frac;
        return el;
      })}
      <text x={cx} y={cy + 5} textAnchor="middle" className="donut-total">
        {total}
      </text>
    </svg>
  );
}

function BarRow({ label, value, max, color }: {
  label: string; value: number; max: number; color: string;
}) {
  return (
    <div className="chart-bar-row">
      <span className="chart-bar-label">{label}</span>
      <div className="chart-bar-track">
        <div className="chart-bar-fill" style={{
          width: `${max ? Math.max(4, (value / max) * 100) : 4}%`,
          background: color,
        }} />
      </div>
      <b>{value}</b>
    </div>
  );
}

const MODE_LABELS: Record<string, string> = {
  ctf: "CTF 夺旗", incident_response: "应急响应",
  authorized_pentest: "授权渗透", hybrid_taskbook: "混合任务书",
  mlps: "等保测评", auto: "自动判定",
};
const STATUS_COLORS: Record<string, string> = {
  completed: "var(--orchestrator)", failed: "var(--attack)",
  running: "var(--recon)", active: "var(--recon)",
  idle: "var(--scout, var(--recon))",
  interrupted: "var(--dim)",
  cancelled: "var(--dim)", pending: "var(--dim)",
};
// idle：任务已终态、常驻容器还热着——没有任务在跑，下一条消息可直接续跑。
// interrupted：进程重启时被收敛的会话——没有进程在跑，但 phase 未终态，可恢复。
const STATUS_LABELS: Record<string, string> = {
  completed: "已完成", failed: "已失败", cancelled: "已取消",
  active: "进行中", running: "进行中", idle: "空闲（热）",
  interrupted: "已中断", pending: "等待中",
};

export function DashboardView({ onOpenSession }: { onOpenSession: (id: string) => void }) {
  const [data, setData] = useState<DashboardData | null>(null);
  useEffect(() => {
    api.dashboard().then(setData).catch(() => setData(null));
  }, []);
  if (!data) return <EmptyHint text="仪表板加载中…" />;
  const statusData = Object.entries(data.by_status).map(([label, value]) => ({
    label, value, color: STATUS_COLORS[label] || "var(--dim)",
  }));
  const modeEntries = Object.entries(data.by_mission);
  const modeMax = Math.max(1, ...modeEntries.map(([, v]) => v));
  const stats = [
    { label: "任务总数", value: data.total, icon: Activity },
    { label: "完成 / 成功率", value: `${data.settled_completed ?? data.by_status.completed ?? 0} / ${data.success_rate ?? "—"}%`, icon: TrendingUp },
    { label: "资产台账", value: data.assets_total, icon: Database },
    { label: "等保判定", value: data.mlps_verdicts, icon: ShieldAlert },
    { label: "Token 用量(30d)", value: data.token_usage.total_tokens ?? "—", icon: Gauge },
  ];
  return (
    <>
      <ViewHeader title="仪表板" sub="OPERATIONS DASHBOARD / 全局运行态势" />
      <div className="dash-stats">
        {stats.map((s) => (
          <article key={s.label} className="dash-stat">
            <s.icon size={16} />
            <b>{s.value}</b>
            <span>{s.label}</span>
          </article>
        ))}
      </div>
      <div className="dash-grid">
        <section className="dash-card">
          <header>任务状态分布</header>
          <div className="dash-donut-wrap">
            <Donut data={statusData} />
            <ul>
              {statusData.map((d) => (
                <li key={d.label}>
                  <i style={{ background: d.color }} />
                  {STATUS_LABELS[d.label] || d.label}: <b>{d.value}</b>
                </li>
              ))}
            </ul>
          </div>
        </section>
        <section className="dash-card">
          <header>任务模式分布</header>
          {modeEntries.length
            ? modeEntries.map(([mode, value]) => (
                <BarRow key={mode} label={MODE_LABELS[mode] || mode}
                  value={value} max={modeMax} color="var(--recon)" />
              ))
            : <p className="mini muted">暂无数据</p>}
        </section>
        <section className="dash-card dash-wide">
          <header>近期任务（点击进入控制台）</header>
          <table className="dash-table">
            <thead><tr><th>任务</th><th>目标</th><th>模式</th><th>状态</th><th>时间</th></tr></thead>
            <tbody>
              {data.recent.map((s) => (
                <tr key={s.id} onClick={() => onOpenSession(s.id)}>
                  <td className="ellip">{(s.title || s.id).slice(0, 30)}</td>
                  <td className="ellip">{String(s.target || "—").slice(-30)}</td>
                  <td>{s.run_mode === "fast" ? "⚡ FAST" : "STD"}</td>
                  <td>{STATUS_LABELS[s.status] || s.status}</td>
                  <td className="mini">{String(s.created_at || "").slice(0, 16)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      </div>
    </>
  );
}

/* ── 资产管理 ── */

type AssetFilter = "all" | "host:port" | "host-only" | "domain";

export function AssetsView({ sessions, activeId, onSelect }: {
  sessions: Session[]; activeId: string; onSelect: (id: string) => void;
}) {
  const { intel, loading } = useSessionIntel(activeId);
  const [filter, setFilter] = useState<AssetFilter>("all");
  const [search, setSearch] = useState("");
  const assets = useMemo(() => {
    const all = intel?.assets || [];
    return all.filter((a) => {
      if (filter === "host:port" && a.port == null) return false;
      if (filter === "host-only" && a.port != null) return false;
      if (filter === "domain" && !/[a-z]/i.test(a.host)) return false;
      if (search && !`${a.host} ${a.service}`.toLowerCase().includes(search.toLowerCase()))
        return false;
      return true;
    });
  }, [intel, filter, search]);
  const tabs: { id: AssetFilter; label: string }[] = [
    { id: "all", label: `全部 ${intel?.assets.length || 0}` },
    { id: "host:port", label: `主机:端口 ${intel?.assets.filter((a) => a.port != null).length || 0}` },
    { id: "host-only", label: `仅主机 ${intel?.assets.filter((a) => a.port == null).length || 0}` },
    { id: "domain", label: `域名 ${intel?.assets.filter((a) => /[a-z]/i.test(a.host)).length || 0}` },
  ];
  return (
    <>
      <ViewHeader
        title="资产管理" sub="ASSET INVENTORY / 按任务台账查看测绘与侦察发现"
      />
      <div className="intel-layout">
      <SessionListPanel sessions={sessions} activeId={activeId} onSelect={onSelect} />
      <div className="intel-content">
      {!activeId ? <EmptyHint text="选择一个任务查看其资产台账" /> : !intel ? (
        <EmptyHint text={loading ? "加载中…" : "该任务暂无情报数据（任务仍在执行或数据不可用）"} />
      ) : (
        <>
          <div className="asset-tabs">
            {tabs.map((t) => (
              <button key={t.id} className={filter === t.id ? "active" : ""}
                onClick={() => setFilter(t.id)}>{t.label}</button>
            ))}
            <input className="asset-search" placeholder="搜索资产 / 服务…"
              value={search} onChange={(e) => setSearch(e.target.value)} />
          </div>
          {assets.length ? (
            <table className="asset-table">
              <thead><tr>
                <th>资产</th><th>端口</th><th>服务</th><th>来源</th>
                <th>置信度</th><th>首次发现</th><th>最近活动</th><th>证据</th>
              </tr></thead>
              <tbody>
                {assets.map((a) => (
                  <tr key={a.id}>
                    <td><b>{a.host}</b></td>
                    <td>{a.port ?? "—"}</td>
                    <td>{a.service || "—"}</td>
                    <td className="mini">{a.source || "—"}</td>
                    <td>{Math.round((a.confidence || 0) * 100)}%</td>
                    <td className="mini">{String(a.first_seen || "").slice(5, 16)}</td>
                    <td className="mini">{String(a.last_seen || "").slice(5, 16)}</td>
                    <td>{a.evidence_ids?.length || 0}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <EmptyHint text="该筛选下无资产（先在控制台跑一轮测绘/侦察）" />}
        </>
      )}
      </div>
      </div>
    </>
  );
}

/* ── 威胁建模（思维导图 SVG）── */

export function ThreatsView({ sessions, activeId, onSelect }: {
  sessions: Session[]; activeId: string; onSelect: (id: string) => void;
}) {
  const { intel, loading } = useSessionIntel(activeId);
  const graph = useMemo(() => {
    if (!intel) return null;
    const chain = intel.attack_chain || [];
    const chainNodes = chain.slice(-8).map((step, index) => ({
      id: `c${index}`, label: String(step.objective || "攻击步骤").slice(0, 22),
      sub: [step.service, step.cve].filter(Boolean).join(" · ") || "攻击步骤",
      kind: "chain" as const,
    }));
    const threats = (intel.hypotheses || []).slice(-6).map((h, index) => ({
      id: `h${index}`,
      label: String(h.statement || "假设").slice(0, 26),
      sub: String(h.status || "active"),
      kind: h.status === "rejected" ? ("rejected" as const) : ("threat" as const),
    }));
    const rootX = 130, rootY = 240;
    const chainX = 380;
    const chainStep = 78;
    const threatX = 380;
    const threatStep = 64;
    const chainYs = chainNodes.map((_, index) =>
      60 + index * chainStep + (240 - chainNodes.length * chainStep) / 2);
    const threatCount = threats.length;
    const threatYs = threats.map((_, index) =>
      (chainNodes.length ? 240 : 140) + (index - (threatCount - 1) / 2) * threatStep);
    const nodes = [
      { id: "root", x: rootX, y: rootY, label: "攻击目标", sub: intel.target.slice(-30), kind: "root" as const },
      ...chainNodes.map((node, index) => ({ ...node, x: chainX, y: chainYs[index] })),
      ...threats.map((node, index) => ({ ...node, x: threatX + 260, y: threatYs[index] })),
    ];
    const edges = [
      ...chainNodes.map((_, index) => ({
        from: "root", to: `c${index}`,
        color: index === chainNodes.length - 1 ? "var(--attack)" : "var(--recon)",
      })),
      ...threats.map((_, index) => ({
        from: "root", to: `h${index}`,
        color: threats[index].kind === "rejected" ? "var(--dim)" : "var(--brain)",
      })),
    ];
    const height = Math.max(420, 60 + Math.max(chainNodes.length * chainStep,
      threatCount * threatStep) + 60);
    return { nodes, edges, width: 980, height };
  }, [intel]);

  return (
    <>
      <ViewHeader
        title="威胁建模" sub="THREAT MODEL / 攻击链与假设的思维导图视图"
      />
      <div className="intel-layout">
      <SessionListPanel sessions={sessions} activeId={activeId} onSelect={onSelect} />
      <div className="intel-content">
            {!activeId ? <EmptyHint text="选择一个任务查看威胁建模" /> : !intel ? (
        <EmptyHint text={loading ? "加载中…" : "该任务暂无威胁数据"} />
      ) : (
        <>
                    <div className="threat-chips">
            <span className="chip">攻击链 {intel.attack_chain.length}</span>
            <span className="chip">假设 {intel.hypotheses.length}</span>
            <span className="chip">发现 {intel.findings.length}</span>
            <span className="chip">IOC {intel.iocs.length}</span>
            {intel.flag && <span className="chip ok">FLAG ✓</span>}
          </div>
          <div className="graph-canvas">
            {graph && graph.nodes.length > 1 ? (
              <svg viewBox={`0 0 ${graph.width} ${graph.height}`} className="graph-svg">
                {graph.edges.map((edge, index) => {
                  const from = graph.nodes.find((n) => n.id === edge.from);
                  const to = graph.nodes.find((n) => n.id === edge.to);
                  if (!from || !to) return null;
                  const x1 = from.x + 110, y1 = from.y;
                  const x2 = to.x - 8, y2 = to.y;
                  return <path key={index}
                    d={`M ${x1} ${y1} C ${x1 + 70} ${y1}, ${x2 - 70} ${y2}, ${x2} ${y2}`}
                    fill="none" stroke={edge.color} strokeWidth={1.6} opacity={0.75} />;
                })}
                {graph.nodes.map((node) => (
                  <g key={node.id} transform={`translate(${node.x - 110}, ${node.y - 26})`}
                    className={`graph-node ${node.kind}`}>
                    <rect width={220} height={52} rx={7} />
                    <text x={12} y={22}>{node.label}</text>
                    <text x={12} y={40} className="node-sub">{node.sub}</text>
                  </g>
                ))}
              </svg>
            ) : <EmptyHint text="攻击链与假设尚未产生（先在控制台推进任务）" />}
          </div>
          {!!intel.iocs.length && (
            <div className="ioc-strip">
              <b>IOC：</b>
              {intel.iocs.slice(0, 12).map((ioc) => (
                <code key={ioc.id}>{ioc.content.replace("IOC[", "").replace("]: ", " ↦ ")}</code>
              ))}
            </div>
          )}
        </>
      )}
      </div>
      </div>
    </>
  );
}

/* ── 发现与报告 ── */

function saveBlob(name: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

function attemptDuration(start?: string, end?: string): string {
  if (!start || !end) return "—";
  const ms = new Date(end).getTime() - new Date(start).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "—";
  return ms < 1000 ? "<1s" : `${Math.round(ms / 1000)}s`;
}

const ATTEMPT_STATUS_LABELS: Record<string, string> = {
  running: "进行中", success: "成功", failure: "失败", interrupted: "中断",
};

export function ReportsView({ sessions, activeId, onSelect }: {
  sessions: Session[]; activeId: string; onSelect: (id: string) => void;
}) {
  const { intel, loading } = useSessionIntel(activeId);
  const attempts = intel?.attempts ?? [];
  const [consent, setConsent] = useState<boolean | null>(null);
  const [consentBusy, setConsentBusy] = useState(false);
  const containmentApproved = consent ?? intel?.containment_approved ?? false;
  const containmentActions = intel?.containment_actions ?? [];
  useEffect(() => { setConsent(null); }, [activeId]);
  const [pdfUrl, setPdfUrl] = useState("");
  const [artifacts, setArtifacts] = useState<
    { path: string; size: number; modified_at: string }[]
  >([]);
  const [reportAvailable, setReportAvailable] = useState(false);
  const [markdownAvailable, setMarkdownAvailable] = useState(false);
  const [notice, setNotice] = useState("");

  useEffect(() => {
    setPdfUrl(""); setArtifacts([]); setReportAvailable(false);
    setMarkdownAvailable(false); setNotice("");
    if (!activeId) return;
    let cancelled = false;
    let objectUrl = "";
    // PDF 预览走 Blob URL：iframe 的 src 无法携带 JWT 请求头，先用带鉴权的
    // api.report 拉回 Blob 再生成 objectURL 交给内嵌查看器；先看 report_available
    // 再拉，避免必败请求。拉取失败保持空态提示，不影响下载按钮可用性。
    api.session(activeId)
      .then((d) => {
        if (cancelled) return;
        setReportAvailable(!!d.report_available);
        setMarkdownAvailable(!!d.markdown_available);
        if (!d.report_available) return;
        api.report(activeId)
          .then((blob) => {
            if (cancelled) return;
            objectUrl = URL.createObjectURL(blob);
            setPdfUrl(objectUrl);
          })
          .catch(() => undefined);
      })
      .catch(() => {
        if (!cancelled) {
          setReportAvailable(false);
          setMarkdownAvailable(false);
        }
      });
    api.artifacts(activeId)
      .then((r) => { if (!cancelled) setArtifacts(r.artifacts || []); })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [activeId]);

  const download = async (kind: "pdf" | "markdown" | "jsonl") => {
    if (!activeId) return;
    setNotice("下载中…");
    try {
      // 统一走 api.ts 的下载函数：token 与请求封装单一来源
      // （此前手写 fetch 误用 "lingshu-token" 键名，读到空 token 导致 401）。
      const blob = kind === "pdf"
        ? await api.report(activeId)
        : kind === "markdown"
          ? await api.reportMarkdown(activeId)
          : await api.jsonl(activeId);
      const names = { pdf: "report.pdf", markdown: "report.md", jsonl: "session.jsonl" };
      saveBlob(`${activeId.slice(0, 8)}-${names[kind]}`, blob);
      setNotice("已下载");
    } catch (err) { setNotice(String(err)); }
  };

  const records = intel?.evidence_records || [];
  const verdictColor: Record<string, string> = {
    verified: "ok", failed: "err", unverified: "",
  };

  return (
    <>
      <ViewHeader
        title="发现与报告" sub="FINDINGS & REPORTS / 报告交付、证据记录与任务产物"
      />
      <div className="intel-layout">
      <SessionListPanel sessions={sessions} activeId={activeId} onSelect={onSelect} />
      <div className="intel-content">
                <div className="report-actions">
            <button className="danger-button" disabled={!reportAvailable}
              onClick={() => download("pdf")}>下载 PDF 报告</button>
            <button className="quiet-button" disabled={!markdownAvailable}
              onClick={() => download("markdown")}>下载 Markdown</button>
            <button className="quiet-button" onClick={() => download("jsonl")}>下载会话 JSONL</button>
            {!reportAvailable && <span className="mini muted">该会话无收尾总结，无可下载报告</span>}
            {notice && <span className="mini">{notice}</span>}
          </div>
      {!activeId ? <EmptyHint text="选择一个任务查看报告与证据" /> : !intel ? (
        <EmptyHint text={loading ? "加载中…" : "该任务暂无报告数据"} />
      ) : (
        <>
          {activeId && intel?.mission_mode === "incident_response" ? (
            <section className="report-card">
              <header>
                处置通道 <span>{containmentApproved ? "已授权" : "未授权"}</span>
              </header>
              <div className="map-toolbar">
                <button
                  type="button"
                  className={containmentApproved ? "quiet-button" : "danger-button"}
                  disabled={consentBusy}
                  onClick={async () => {
                    setConsentBusy(true);
                    try {
                      const result = await api.containmentConsent(
                        activeId, !containmentApproved,
                      );
                      setConsent(result.containment_approved);
                      setNotice(
                        result.containment_approved
                          ? "已授权处置：Agent 可执行封禁/隔离，命令与回滚均入审计链"
                          : "已撤销处置授权",
                      );
                    } catch (err) {
                      setNotice(`处置授权失败：${String(err)}`);
                    } finally {
                      setConsentBusy(false);
                    }
                  }}
                >
                  {containmentApproved ? "撤销处置授权" : "授权处置"}
                </button>
                <span className="mini muted">
                  处置会改本机状态（防火墙/隔离目录）。授权后 Agent 才可执行，
                  且只能走封闭动作目录；每条命令都带回滚记录。
                </span>
              </div>
              {containmentActions.length ? (
                <div className="superadmin-table-wrap">
                  <table className="superadmin-table">
                    <thead>
                      <tr><th>动作</th><th>目标</th><th>命令</th><th>返回码</th><th>回滚</th></tr>
                    </thead>
                    <tbody>
                      {containmentActions.slice().reverse().map((item, index) => (
                        <tr key={`${item.kind}:${item.target}:${index}`}>
                          <td><code>{item.kind}</code></td>
                          <td>{item.target}</td>
                          <td><code>{item.command}</code></td>
                          <td>{item.result?.returncode ?? "—"}</td>
                          <td>{item.rollback ? <code>{item.rollback}</code> : "不可逆"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="mini muted">尚未执行任何处置动作。</p>
              )}
            </section>
          ) : null}
          {attempts.length ? (
            <section className="report-card">
              <header>行动时间线 <span>{attempts.length}</span></header>
              <div className="superadmin-table-wrap">
                <table className="superadmin-table">
                  <thead>
                    <tr>
                      <th>开始</th><th>动作</th><th>专家</th><th>目标</th>
                      <th>状态</th><th>耗时</th><th>信息增益</th><th>结果</th>
                    </tr>
                  </thead>
                  <tbody>
                    {attempts.slice(-40).reverse().map((item) => (
                      <tr key={item.id}>
                        <td>{item.started_at ? item.started_at.slice(11, 19) : "—"}</td>
                        <td><code>{item.action_type}</code></td>
                        <td>{item.agent}</td>
                        <td>{item.target}</td>
                        <td>{ATTEMPT_STATUS_LABELS[item.status] || item.status}</td>
                        <td>{attemptDuration(item.started_at, item.completed_at)}</td>
                        <td>{item.information_gain || "—"}</td>
                        <td>{(item.result_summary || "").slice(0, 80) || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ) : null}
          <div className="reports-grid">
            <section className="report-card">
              <header>测评报告预览 {pdfUrl ? "" : "（暂无，任务收尾后生成）"}</header>
              {pdfUrl ? (
                <iframe
                  className="report-pdf"
                  src={pdfUrl}
                  title="测评报告 PDF 预览"
                />
              ) : (
                <p className="mini muted report-empty">任务收尾后 Summary 智能体生成报告，此处可在线预览与下载。</p>
              )}
            </section>
            <section className="report-card">
              <header>证据记录 <span>{records.length}</span></header>
              <div className="evidence-records">
                {records.length ? records.slice().reverse().map((item) => (
                  <details key={item.id} className="evidence-line">
                    <summary>
                      <b>{item.id}</b>
                      <span>{item.source}</span>
                      <i className={item.kind === "attack_report" ? "attack" : ""}>{item.kind}</i>
                      {item.verification?.status && (
                        <em className={verdictColor[item.verification.status] || ""}>
                          {item.verification.status}
                        </em>
                      )}
                    </summary>
                    <p>{item.summary.slice(0, 600)}</p>
                    <small>{item.category || "—"} · 置信度 {Math.round((item.confidence || 0) * 100)}% · {String(item.created_at || "").slice(0, 19)}</small>
                  </details>
                )) : <p className="mini muted">暂无证据记录。</p>}
              </div>
            </section>
            <section className="report-card">
              <header>任务产物 <span>{artifacts.length}</span></header>
              <div className="artifact-records">
                {artifacts.length ? artifacts.slice().reverse().map((item) => (
                  <button key={item.path} className="artifact-row" onClick={async () => {
                    try {
                      setNotice("下载中…");
                      const blob = await api.artifactFile(activeId, item.path);
                      saveBlob(item.path.split("/").pop() || "artifact", blob);
                      setNotice("已下载");
                    } catch (err) { setNotice(String(err)); }
                  }} title={`下载 ${item.path}`}>
                    <b>{item.path.split("/").pop()}</b>
                    <small>{item.path}</small>
                    <em>{Math.max(1, Math.round(item.size / 1024))} KB</em>
                  </button>
                )) : <p className="mini muted">暂无产物文件；工具输出与截图落盘后在此显示。</p>}
              </div>
            </section>
          </div>
        </>
      )}
      </div>
      </div>
    </>
  );
}

/* ── 资产测绘（拓扑图 SVG）── */

function groupKey(host: string): string {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    const parts = host.split(".");
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }
  const parts = host.split(".");
  return parts.length > 2 ? parts.slice(-2).join(".") : host;
}

export function MappingView({ sessions, activeId, onSelect }: {
  sessions: Session[]; activeId: string; onSelect: (id: string) => void;
}) {
  const [tick, setTick] = useState(0);
  const { intel, loading } = useSessionIntel(activeId, tick);
  const [layout, setLayout] = useState<"grouped" | "tree">("grouped");
  const [hostFilter, setHostFilter] = useState("");
  const [query, setQuery] = useState("");
  const activeSession = sessions.find((item) => item.id === activeId);
  // 端点由专家报告增量登记：订阅会话 SSE，收到 endpoint_updated 就重取，
  // 不再按固定 20 秒轮询。afterSeq 取最大安全整数——历史由初次拉取负责，
  // 这里只要本轮新事件；断流/卸载由 AbortController 收尾。
  const refreshTimer = useRef<number | null>(null);
  const scheduleRefresh = () => {
    // 一份侦察报告可能一次登记几十个端点；合并成一个 300ms 窗口内的重取。
    if (refreshTimer.current !== null) return;
    refreshTimer.current = window.setTimeout(() => {
      refreshTimer.current = null;
      setTick((value) => value + 1);
    }, 300);
  };
  useEffect(() => {
    if (!activeId || !activeSession?.is_live) return;
    const controller = new AbortController();
    void (async () => {
      try {
        for await (const event of stream(
          activeId, controller.signal, Number.MAX_SAFE_INTEGER,
        )) {
          const kind = String(event.type || event.event_type || "");
          if (kind === "endpoint_updated") {
            scheduleRefresh();
          }
          if (kind === "mission_end" || kind === "mission_cancelled") {
            // 收尾补一次，拿到最后一个事件对应的事务提交结果。
            scheduleRefresh();
            break;
          }
        }
      } catch {
        /* 视图卸载或连接中断：初次拉取已给出当前快照，下次进入会重新订阅 */
      }
    })();
    return () => {
      controller.abort();
      if (refreshTimer.current !== null) {
        window.clearTimeout(refreshTimer.current);
        refreshTimer.current = null;
      }
    };
  }, [activeId, activeSession?.is_live]);
  const graph = useMemo(() => {
    if (!intel || !intel.assets.length) return null;
    const groups = new Map<string, typeof intel.assets>();
    for (const asset of intel.assets) {
      const key = groupKey(asset.host);
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key)!.push(asset);
    }
    const rootX = 70, rootY = 200;
    const groupX = 330;
    const nodes: { id: string; x: number; y: number; label: string;
                   sub: string; kind: string }[] = [
      { id: "root", x: rootX, y: rootY, label: "攻击目标",
        sub: intel.target.slice(-26), kind: "root" },
    ];
    const edges: { from: string; to: string; color: string }[] = [];
    const groupEntries = [...groups.entries()];
    if (layout === "tree") {
      // 层次分组：目标 → 各资产（拍平）
      const step = Math.min(58, 420 / Math.max(1, intel.assets.length));
      const startY = 200 - ((intel.assets.length - 1) * step) / 2;
      intel.assets.slice(0, 14).forEach((asset, index) => {
        nodes.push({ id: `a${index}`, x: 380, y: startY + index * step,
          label: asset.host, sub: asset.service || (asset.port ? `:${asset.port}` : ""),
          kind: "asset" });
        edges.push({ from: "root", to: `a${index}`, color: "var(--recon)" });
      });
    } else {
      // 成组思维导图：目标 → 分组 → 资产
      const groupStep = Math.max(120, 520 / Math.max(1, groupEntries.length));
      groupEntries.forEach(([key, items], gIndex) => {
        const gY = 60 + gIndex * groupStep + groupStep / 2;
        nodes.push({ id: `g${gIndex}`, x: groupX, y: gY, label: key,
          sub: `${items.length} 项资产`, kind: "group" });
        edges.push({ from: "root", to: `g${gIndex}`, color: "var(--orchestrator)" });
        items.slice(0, 6).forEach((asset, aIndex) => {
          const aY = gY + (aIndex - (Math.min(items.length, 6) - 1) / 2) * 44;
          nodes.push({ id: `g${gIndex}a${aIndex}`, x: 660, y: aY,
            label: asset.host,
            sub: asset.service || (asset.port ? `:${asset.port}` : ""),
            kind: "asset" });
          edges.push({ from: `g${gIndex}`, to: `g${gIndex}a${aIndex}`,
            color: "var(--line)" });
        });
      });
    }
    const height = Math.max(440, 80 + Math.max(
      groupEntries.length * 130, intel.assets.length * 46));
    return { nodes, edges, width: 1020, height };
  }, [intel, layout]);

  // intel 可能为 null（未选会话/加载失败）；端点表直接消费这一份快照。
  const endpoints = intel?.endpoints ?? [];
  const observers = intel?.observers ?? [];
  const hostOptions = useMemo(() => {
    const counts = new Map<string, number>();
    for (const endpoint of intel?.endpoints ?? []) {
      counts.set(endpoint.host, (counts.get(endpoint.host) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
  }, [intel]);
  const needle = query.trim().toLowerCase();
  const visibleEndpoints = endpoints.filter((endpoint) => {
    if (hostFilter && endpoint.host !== hostFilter) return false;
    if (!needle) return true;
    return `${endpoint.host}${endpoint.port ?? ""}${endpoint.path}${endpoint.title || ""}`
      .toLowerCase()
      .includes(needle);
  });

  return (
    <>
      <ViewHeader
        title="资产测绘" sub="ASSET MAPPING / 测绘发现的关系拓扑"
      />
      <div className="intel-layout">
      <SessionListPanel sessions={sessions} activeId={activeId} onSelect={onSelect} />
      <div className="intel-content">
            {!activeId ? <EmptyHint text="选择一个任务查看资产拓扑" /> : !intel ? (
        <EmptyHint text={loading ? "加载中…" : "该任务暂无测绘数据"} />
      ) : !graph && !endpoints.length && !observers.length ? (
        <EmptyHint text="暂无测绘资产（先在控制台执行测绘/侦察，或接入外部测绘引擎）" />
      ) : (
        <>
          {graph && (
            <>
                    <div className="map-toolbar">
            <select value={layout} onChange={(e) => setLayout(e.target.value as typeof layout)}>
              <option value="grouped">成组思维导图</option>
              <option value="tree">层次分组</option>
            </select>
            <span className="chip">布局适应画布 · 节点 {graph.nodes.length}</span>
          </div>
          <div className="graph-canvas tall">
            <svg viewBox={`0 0 ${graph.width} ${graph.height}`} className="graph-svg">
              {graph.edges.map((edge, index) => {
                const from = graph.nodes.find((n) => n.id === edge.from);
                const to = graph.nodes.find((n) => n.id === edge.to);
                if (!from || !to) return null;
                const x1 = from.x + 130, y1 = from.y;
                const x2 = to.x - 6, y2 = to.y;
                return <path key={index}
                  d={`M ${x1} ${y1} C ${x1 + 80} ${y1}, ${x2 - 80} ${y2}, ${x2} ${y2}`}
                  fill="none" stroke={edge.color} strokeWidth={1.6} opacity={0.8} />;
              })}
              {graph.nodes.map((node) => (
                <g key={node.id} transform={`translate(${node.x}, ${node.y - 24})`}
                  className={`graph-node ${node.kind}`}>
                  <rect width={190} height={48} rx={7} />
                  <text x={12} y={21}>{node.label.slice(0, 26)}</text>
                  <text x={12} y={38} className="node-sub">{node.sub.slice(0, 30)}</text>
                </g>
              ))}
            </svg>
          </div>
            </>
          )}
          {endpoints.length ? (
            <section className="dash-card dash-wide">
              <header>端点（{visibleEndpoints.length}/{endpoints.length}）</header>
              <div className="map-toolbar">
                <input
                  className="map-search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="搜索路径 / 标题 / 主机…"
                />
                <button type="button" className="quiet-button"
                  onClick={() => setTick((value) => value + 1)}>
                  刷新
                </button>
                {activeSession?.is_live ? <span className="chip">运行中 · 实时更新</span> : null}
              </div>
              <div className="map-toolbar">
                <button type="button"
                  className={`chip ${hostFilter ? "" : "selected"}`}
                  onClick={() => setHostFilter("")}>
                  全部（{endpoints.length}）
                </button>
                {hostOptions.slice(0, 12).map(([host, count]) => (
                  <button key={host} type="button"
                    className={`chip ${hostFilter === host ? "selected" : ""}`}
                    onClick={() => setHostFilter(hostFilter === host ? "" : host)}>
                    {host}（{count}）
                  </button>
                ))}
              </div>
              <div className="superadmin-table-wrap">
                <table className="superadmin-table">
                  <thead>
                    <tr><th>方法</th><th>主机</th><th>路径</th><th>状态</th><th>标题</th><th>参数</th></tr>
                  </thead>
                  <tbody>
                    {visibleEndpoints.slice(0, 300).map((ep) => (
                      <tr key={ep.id}>
                        <td><code>{ep.method}</code></td>
                        <td>{ep.host}{ep.port ? `:${ep.port}` : ""}</td>
                        <td><code>{ep.path}</code></td>
                        <td>{ep.status ?? "—"}</td>
                        <td>{ep.title || "—"}</td>
                        <td>{ep.params?.length ? ep.params.join("、") : "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {!visibleEndpoints.length && (
                <p className="empty-note">没有匹配的端点；清空搜索或切换主机筛选。</p>
              )}
            </section>
          ) : null}
          {observers.length ? (
            <section className="dash-card dash-wide">
              <header>观测对象（攻击者基础设施）（{observers.length}）</header>
              <p className="mini muted">
                只登记、不出网：这些地址来自应急响应的 IOC 抽取，可用于封禁处置与
                被动分析；主动扫描仍会被授权校验拦截。
              </p>
              <div className="superadmin-table-wrap">
                <table className="superadmin-table">
                  <thead>
                    <tr><th>IP</th><th>角色</th><th>来源</th><th>首次观测</th><th>最近观测</th><th>证据</th></tr>
                  </thead>
                  <tbody>
                    {observers.map((item) => (
                      <tr key={item.ip}>
                        <td><code>{item.ip}</code></td>
                        <td>{item.role || "attacker-infra"}</td>
                        <td>{item.source || "—"}</td>
                        <td className="mini">{item.first_seen ? item.first_seen.slice(0, 19).replace("T", " ") : "—"}</td>
                        <td className="mini">{item.last_seen ? item.last_seen.slice(0, 19).replace("T", " ") : "—"}</td>
                        <td className="ellip" title={item.evidence || ""}>{item.evidence || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ) : null}
        </>
      )}
      </div>
      </div>
    </>
  );
}

/* ── C2 作战台 ── */

type C2Overview = Awaited<ReturnType<typeof api.sessionC2>>;
type ImplementedTarget = C2Overview["implemented"][number];

const IMPLEMENTED_STATUS_LABELS: Record<string, string> = {
  active: "活跃", stopped: "已停止", closed: "已关闭",
  killed: "已结束", unknown: "未知",
};

function buildC2ControlInstruction(item: ImplementedTarget): string {
  if (item.kind === "listener") {
    return [
      "【操作员从 C2 作战台再次控制】",
      `已实施的监听器：job ${item.job_id}（${item.target}，payload ${item.payload || "未知"}）。`,
      '先用 c2(action="status") 与 c2(action="sessions") 复核当前状态；',
      "若监听器已停止，按白名单 payload 与本机 LHOST 重新启动并说明参数；",
      "若已有会话，按最小验证执行一条命令即可，不扩大范围。",
    ].join("\n");
  }
  return [
    "【操作员从 C2 作战台再次控制】",
    `已确认会话：${item.session_id || "（无 id）"} @ ${item.host || item.target}。`,
    '先用 c2(action="sessions") 复核会话是否仍在线；',
    `随后按最小验证执行 c2(action="exec", session_id="${item.session_id}", command="<一条只读命令>")；`,
    "若会话已失效，说明原因并按白名单重建；不扩大范围、不额外植入持久化。",
  ].join("\n");
}

export function C2View({ sessions, activeId, onSelect }: {
  sessions: Session[]; activeId: string; onSelect: (id: string) => void;
}) {
  const [data, setData] = useState<C2Overview | null>(null);
  const [loading, setLoading] = useState(false);
  const [tick, setTick] = useState(0);
  const [sending, setSending] = useState(false);
  const [notice, setNotice] = useState("");
  const activeSession = sessions.find((item) => item.id === activeId);
  // 刷新（15s / 手动）时保留旧快照，只有“切到另一个会话”才重新进入加载态。
  const ready = !!data && data.session_id === activeId;
  const view = ready ? data : null;

  useEffect(() => {
    if (!activeId) { setData(null); return; }
    let cancelled = false;
    setLoading(true);
    api.sessionC2(activeId)
      .then((value) => { if (!cancelled) { setData(value); setNotice(""); } })
      .catch((err) => { if (!cancelled) setNotice(`刷新失败：${String(err)}`); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [activeId, tick]);

  // msfrpcd 是外部进程，作业/会话变化不走 Agent SSE；授权后每 15 秒刷新一次。
  useEffect(() => {
    if (!activeId || !view?.approved) return;
    const timer = window.setInterval(() => setTick((value) => value + 1), 15000);
    return () => window.clearInterval(timer);
  }, [activeId, view?.approved]);

  const status = view?.status;
  const jobs = status?.jobs ?? [];
  const c2sessions = status?.sessions ?? [];
  const actions = view?.actions ?? [];
  const implemented = view?.implemented ?? [];
  const fastMode = (view?.run_mode || "standard") === "fast";
  const blockedReason = !view?.approved
    ? "创建任务时未授权 C2：作战台不提供补授权，需新建任务并勾选授权。"
    : "";

  const launchControl = async (item: ImplementedTarget) => {
    if (!activeId || sending || blockedReason) return;
    setSending(true);
    setNotice("");
    try {
      const result = (await api.send(
        activeId, buildC2ControlInstruction(item),
      )) as { status?: string };
      if (result.status === "turn_accepted") {
        setNotice("已重开会话并下发再次控制指令（续跑一轮）。");
      } else if (result.status === "steering") {
        setNotice("任务运行中：再次控制指令已插话，行动指挥将调整计划。");
      } else if (result.status === "sent") {
        setNotice("再次控制指令已入队，等待调度者处理。");
      } else if (result.status === "duplicate") {
        setNotice("与上一条指令重复，已忽略。");
      } else {
        setNotice("再次控制指令已提交。");
      }
      setTick((value) => value + 1);
    } catch (err) {
      setNotice(`下发失败：${String(err)}`);
    } finally {
      setSending(false);
    }
  };

  return (
    <>
      <ViewHeader title="C2 作战台" sub="COMMAND & CONTROL / METASPLOIT RPC" />
      <div className="intel-layout">
        <SessionListPanel sessions={sessions} activeId={activeId} onSelect={onSelect} />
        <div className="intel-content">
          {!activeId ? <EmptyHint text="选择一个任务查看 C2 状态" /> : !ready ? (
            <EmptyHint text={loading ? "加载中…" : (notice || "暂无数据")} />
          ) : (
            <>
              <section className="dash-card dash-wide">
                <header>授权状态（创建任务时授予）</header>
                <div className="dash-stats">
                  <article className="dash-stat">
                    <RadioTower size={16} />
                    <b>{view?.approved ? "已授权" : "未授权"}</b>
                    <span>C2 通道</span>
                  </article>
                  <article className="dash-stat">
                    <Target size={16} />
                    <b>{jobs.length}</b>
                    <span>监听作业</span>
                  </article>
                  <article className="dash-stat">
                    <Crosshair size={16} />
                    <b>{c2sessions.length}</b>
                    <span>活动会话</span>
                  </article>
                  <article className="dash-stat">
                    <Radar size={16} />
                    <b>{implemented.length}</b>
                    <span>已实施 C2</span>
                  </article>
                </div>
                <p className="mini muted">
                  {view?.approved
                    ? "C2 授权已在创建任务时授予，Agent 的 c2 动作不需要再逐会话确认。"
                    : blockedReason}
                  {view?.approval_decision ? ` ${view.approval_decision}` : ""}
                  {view?.approval_resolved_at ? `（${view.approval_resolved_at.slice(0, 19).replace("T", " ")}）` : ""}
                </p>
                <div className="map-toolbar">
                  <button type="button" className="quiet-button" disabled={loading}
                    onClick={() => setTick((value) => value + 1)}>
                    {loading ? "刷新中…" : "刷新状态"}
                  </button>
                  {activeSession?.is_live ? <span className="chip">任务运行中</span> : null}
                  {fastMode ? <span className="chip">快速模式 · Captain</span> : null}
                </div>
                {notice ? <p className="mini">{notice}</p> : null}
              </section>

              <section className="dash-card dash-wide">
                <header>已实施 C2（{implemented.length}）</header>
                <p className="mini muted">
                  只显示本任务实际执行过的 C2 目标（监听器 / 会话）。
                  WebShell 线索、未执行的候选不在此显示；需要新目标请在控制台对话中让 Agent 通过 c2 工具实施。
                </p>
                {implemented.length ? (
                  <div className="superadmin-table-wrap">
                    <table className="superadmin-table">
                      <thead>
                        <tr><th>目标</th><th>类型</th><th>状态</th><th>最近动作</th><th>会话 / 作业</th><th>范围</th><th>操作</th></tr>
                      </thead>
                      <tbody>
                        {implemented.map((item) => (
                          <tr key={item.id}>
                            <td className="ellip" title={item.target}>{item.target || "—"}</td>
                            <td>{item.kind === "listener" ? "监听器" : "会话"}</td>
                            <td>{IMPLEMENTED_STATUS_LABELS[item.status] || item.status}</td>
                            <td><code>{item.last_action}</code>{item.command ? ` · ${item.command}` : ""}</td>
                            <td className="ellip">
                              {item.session_id ? `session ${item.session_id}` : `job ${item.job_id}`}
                            </td>
                            <td>{item.host ? (item.in_scope ? "范围内" : "范围外") : "—"}</td>
                            <td>
                              <button type="button" className="quiet-button"
                                disabled={!!blockedReason || sending || !item.host || !item.in_scope}
                                onClick={() => void launchControl(item)}>
                                再次控制
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="empty-note">
                    本任务还没有实际实施过 C2。线索不在这里显示；请先在控制台让 Agent
                    通过 c2 工具建立监听器/会话，动作落库后这里会出现可再次控制的目标。
                  </p>
                )}
              </section>

              <section className="dash-card dash-wide">
                <header>msfrpcd 状态</header>
                {status?.available ? (
                  <>
                    <p className="mini muted">
                      RPC 在线 · 版本 {status.version || "未知"}
                      {view?.approved ? " · 每 15 秒刷新" : " · 未授权时仅展示可用性"}
                    </p>
                    <div className="superadmin-table-wrap">
                      <table className="superadmin-table">
                        <thead>
                          <tr><th>作业 ID</th><th>监听器</th><th>会话</th></tr>
                        </thead>
                        <tbody>
                          {jobs.length ? jobs.map((job) => (
                            <tr key={job.id}><td><code>{job.id}</code></td><td colSpan={2}>{job.name}</td></tr>
                          )) : (
                            <tr><td colSpan={3} className="mini muted">没有监听作业</td></tr>
                          )}
                          {c2sessions.map((item) => (
                            <tr key={`s-${item.id}`}>
                              <td><code>{item.id}</code></td>
                              <td>{item.via || "—"}</td>
                              <td>
                                {item.type} @ {item.host}
                                {item.info ? ` · ${item.info}` : ""}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </>
                ) : (
                  <p className="mini muted">
                    {status?.error || "msfrpcd 未就绪"}。启动方式：
                    <code>msfrpcd -S -n -f -U msf -P &lt;password&gt;</code>，
                    并在「用户与系统设置 → C2 通道」配置连接（或环境变量）。
                  </p>
                )}
              </section>

              <section className="dash-card dash-wide">
                <header>动作历史（{actions.length}）</header>
                {actions.length ? (
                  <div className="superadmin-table-wrap">
                    <table className="superadmin-table">
                      <thead>
                        <tr><th>动作</th><th>目标 / 会话</th><th>命令</th><th>产物</th></tr>
                      </thead>
                      <tbody>
                        {[...actions].reverse().map((item, index) => (
                          <tr key={`${item.action}-${index}`}>
                            <td><code>{item.action}</code></td>
                            <td>{item.target || item.host || item.session_id || item.job_id || "—"}</td>
                            <td className="ellip" title={item.command || ""}>{item.command || "—"}</td>
                            <td className="ellip" title={item.path || ""}>{item.path || "—"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="empty-note">
                    还没有 C2 动作。Agent 通过 c2 工具执行的 listener/exec 等动作会写入审计链并出现在这里。
                  </p>
                )}
              </section>
            </>
          )}
        </div>
      </div>
    </>
  );
}
