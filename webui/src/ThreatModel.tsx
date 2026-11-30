/* 威胁建模数据层与渲染器：访问路径 → 路径下内容 → 漏洞，双视图（树列表 / 思维导图）+ 详情弹窗。
   数据源：/api/session/{id}/intel 的 endpoints / attack_chain / verdicts / evidence_records。
   attack_chain 与 endpoints 之间没有外键（service 是自由文本服务名），用三级确定性启发式关联：
   ① objective/service 里的路径 token 匹配端点；② 时间戳最近的 attack_report 证据经
   endpoint.evidence_ids 桥接；③ 都失败归入「未关联路径的漏洞」。
   端点 path 来自 Markdown 正则抽取，可能带脏尾（如 "/`、HTTP/2"），展示与分组前先清洗。 */
import { memo, useMemo, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { ChevronDown, ChevronRight, FileText, X } from "lucide-react";
import { useSvgZoomPan, ZoomControls } from "./ZoomPan";

/* ── 结构化输入类型（与 IntelViews.SessionIntel 结构兼容，解耦避免循环依赖） ── */

export type ThreatEndpoint = {
  id?: string;
  host?: string;
  port?: number | null;
  scheme?: string;
  path?: string;
  method?: string;
  status?: number | null;
  title?: string;
  params?: string[];
  source?: string;
  evidence_ids?: string[];
  first_seen?: string;
  last_seen?: string;
};
export type ThreatChainStep = {
  timestamp?: string;
  objective?: string;
  report?: string;
  service?: string;
  cve?: string;
  evidence_id?: string;
  /** 精确锚点：本步报告抽出的端点 id（后端 add_attack_step 写入；旧任务无此字段） */
  endpoint_ids?: string[];
  asset_ids?: string[];
  attempt_id?: string;
  anchor_source?: string;
};
export type ThreatFact = {
  id?: string;
  content?: string;
  source?: string;
  evidence_ids?: string[];
  confidence?: number;
  created_at?: string;
};
export type ThreatHypothesis = {
  id?: string;
  statement?: string;
  status?: string;
  confidence?: number;
  supporting_evidence?: string[];
  opposing_evidence?: string[];
  next_validation?: string;
};
export type ThreatEvidence = {
  id?: string;
  source?: string;
  kind?: string;
  summary?: string;
  created_at?: string;
  verification?: {
    status?: string;
    detail?: string;
    replay_command?: string;
  } | null;
};
export type ThreatIntelInput = {
  target?: string;
  endpoints?: ThreatEndpoint[];
  attack_chain?: ThreatChainStep[];
  hypotheses?: ThreatHypothesis[];
  verdicts?: ThreatFact[];
  evidence_records?: ThreatEvidence[];
};

/* ── 树节点与详情载荷 ── */

export type ThreatBadge = { text: string; tone?: string };
export type ThreatNode = {
  id: string;
  type: "group" | "endpoint" | "vuln" | "hypothesis" | "verdict" | "more";
  label: string;
  sub?: string;
  badges: ThreatBadge[];
  children: ThreatNode[];
  detail?: ThreatDetail;
};
export type ThreatDetail =
  | { kind: "group"; title: string; sub?: string; endpoints: ThreatEndpoint[]; vulns: ThreatChainStep[]; hypotheses?: ThreatHypothesis[] }
  | { kind: "endpoint"; endpoint: ThreatEndpoint; url: string; vulns: ThreatChainStep[]; hypotheses: ThreatHypothesis[]; evidences: ThreatEvidence[] }
  | { kind: "vuln"; step: ThreatChainStep; truncated: boolean; evidence: ThreatEvidence | null; endpoints: ThreatEndpoint[] }
  | {
      kind: "hypothesis";
      hypothesis: ThreatHypothesis;
      statusLabel: string;
      statusTone: string;
      endpoints: ThreatEndpoint[];
      supporting: (ThreatEvidence | string)[];
      opposing: (ThreatEvidence | string)[];
    }
  | { kind: "verdict"; fact: ThreatFact; unit: string; verdict: string; evidences: ThreatEvidence[] }
  | { kind: "more"; title: string; hiddenCount: number };

/* 假设状态文案与徽章分档（rejected 弱化，confirmed/supported 转绿） */
export const HYPOTHESIS_STATUS_LABELS: Record<string, string> = {
  proposed: "待验证", testing: "验证中", supported: "证据支持",
  weakened: "证据减弱", rejected: "已排除", confirmed: "已确认",
};
function hypothesisStatusTone(status?: string): string {
  if (status === "confirmed" || status === "supported") return "st-ok";
  if (status === "testing" || status === "weakened") return "st-warn";
  if (status === "rejected") return "st-dim";
  return "";
}

/* 证据验证状态：只有 verified 才能作为成功漏洞结论。 */
export const VERIFICATION_STATUS_LABELS: Record<string, string> = {
  verified: "已验证", failed: "验证失败", unverified: "未验证", skipped: "未重放",
};
export function verificationStatusTone(status?: string): string {
  if (status === "verified") return "st-ok";
  if (status === "failed") return "st-err";
  if (status === "unverified" || status === "skipped") return "st-dim";
  return "";
}

const REPORT_SUMMARY_LIMIT = 800;        // add_attack_step 的 report 截断长度（core/TaskState.py）
const EVIDENCE_BRIDGE_WINDOW_MS = 600_000; // 证据桥接时间窗（同一轮 dispatch_attack 内登记，秒级间隔）

/* ── 路径清洗与分组 ── */

/** 端点路径清洗：截掉 Markdown 抽取带出的脏尾（空白/反引号/引号/括号/全角标点等）。 */
export function cleanEndpointPath(raw: string): string {
  let path = String(raw || "").trim();
  if (!path) return "/";
  const cut = path.search(/[\s`'"<>;,，。、（）()【】]/);
  if (cut > 0) path = path.slice(0, cut);
  if (!path.startsWith("/")) path = `/${path}`;
  return path || "/";
}

/** 访问路径分组键：路径首段（/admin/login → /admin；根路径 → /）。 */
export function topLevelOf(rawPath: string): string {
  const path = cleanEndpointPath(rawPath);
  if (path === "/") return "/";
  return `/${path.split("/")[1]}`;
}

function endpointUrl(endpoint: ThreatEndpoint): string {
  const scheme = endpoint.scheme || "http";
  const host = endpoint.host || "未知主机";
  const port = endpoint.port ? `:${endpoint.port}` : "";
  return `${scheme}://${host}${port}${cleanEndpointPath(endpoint.path || "/")}`;
}

/* ── 漏洞关联 ── */

/** 从文本中提取路径形态 token（/xxx 或带主机的绝对 URL 的 path 部分）。 */
function extractPathTokens(text: string): string[] {
  const tokens = new Set<string>();
  const bare = String(text || "").match(/\/[A-Za-z0-9_\-./]{2,60}/g) || [];
  for (const token of bare) tokens.add(token);
  const urls = String(text || "").match(/https?:\/\/[^\s"'）)】]+/g) || [];
  for (const url of urls) {
    try {
      tokens.add(new URL(url).pathname);
    } catch { /* 非法 URL 忽略 */ }
  }
  return [...tokens].filter((token) => token !== "/");
}

function parseTime(value?: string): number {
  const t = Date.parse(String(value || ""));
  return Number.isFinite(t) ? t : NaN;
}

/** ② 证据桥接：找时间戳最近的 attack_report 证据（同轮 dispatch_attack 登记的）。 */
function nearestAttackEvidence(
  step: ThreatChainStep,
  evidences: ThreatEvidence[],
): ThreatEvidence | null {
  const stepTime = parseTime(step.timestamp);
  if (!Number.isFinite(stepTime)) return null;
  let best: ThreatEvidence | null = null;
  let bestDelta = Infinity;
  for (const evidence of evidences) {
    if (evidence.kind !== "attack_report") continue;
    const evidenceTime = parseTime(evidence.created_at);
    if (!Number.isFinite(evidenceTime)) continue;
    const delta = Math.abs(evidenceTime - stepTime);
    if (delta <= EVIDENCE_BRIDGE_WINDOW_MS && delta < bestDelta) {
      best = evidence;
      bestDelta = delta;
    }
  }
  return best;
}

/** ① 路径 token 匹配：把文本中提到的路径精确/前缀匹配到端点。 */
function endpointsByTextTokens(tokens: string[], endpoints: ThreatEndpoint[]): ThreatEndpoint[] {
  if (!tokens.length) return [];
  return endpoints.filter((endpoint) => {
    const path = cleanEndpointPath(endpoint.path || "/");
    const host = endpoint.host || "";
    return tokens.some((token) => {
      if (token.startsWith("http")) {
        try {
          const url = new URL(token);
          if (url.host && host && url.host !== `${host}${endpoint.port ? `:${endpoint.port}` : ""}`) return false;
          return path.startsWith(url.pathname) || url.pathname.startsWith(path);
        } catch { return false; }
      }
      return path === token || path.startsWith(`${token}/`) || path.startsWith(`${token}?`);
    });
  });
}

function endpointsByPathToken(step: ThreatChainStep, endpoints: ThreatEndpoint[]): ThreatEndpoint[] {
  return endpointsByTextTokens(
    [...extractPathTokens(step.objective || ""), ...extractPathTokens(step.service || "")],
    endpoints,
  );
}

/** 假设关联：① 陈述中的路径 token；② 支持/反对证据 ID 桥接（TaskState 只收录
    存在于 evidence_records 的 ID，故可与 endpoint.evidence_ids 直接求交）。 */
function endpointsByHypothesis(
  hypothesis: ThreatHypothesis,
  endpoints: ThreatEndpoint[],
): ThreatEndpoint[] {
  const byToken = endpointsByTextTokens(extractPathTokens(hypothesis.statement || ""), endpoints);
  if (byToken.length) return byToken;
  const evidenceIds = new Set([
    ...(hypothesis.supporting_evidence || []),
    ...(hypothesis.opposing_evidence || []),
  ]);
  if (!evidenceIds.size) return [];
  return endpoints.filter((endpoint) =>
    (endpoint.evidence_ids || []).some((id) => evidenceIds.has(id)));
}

/** ② 证据桥接匹配：时间最近 attack_report 证据所引用的端点。 */
function endpointsByEvidenceBridge(
  step: ThreatChainStep,
  endpoints: ThreatEndpoint[],
  evidences: ThreatEvidence[],
): { endpoints: ThreatEndpoint[]; evidence: ThreatEvidence | null } {
  const evidence = nearestAttackEvidence(step, evidences);
  if (!evidence?.id) return { endpoints: [], evidence: null };
  return {
    endpoints: endpoints.filter((endpoint) => (endpoint.evidence_ids || []).includes(evidence.id!)),
    evidence,
  };
}

/* ── 等保判定解析 ── */

const VERDICT_RE = /^测评判定\[([^\]]+)\]\s*[:：]\s*([\s\S]+)$/;

export function parseVerdict(content: string): { unit: string; verdict: string; tone: string } | null {
  const match = VERDICT_RE.exec(String(content || "").trim());
  if (!match) return null;
  const result = match[2];
  const tone = result.includes("不符合")
    ? "err"
    : result.includes("部分") ? "warn" : "ok";
  return { unit: match[1], verdict: result.split(/[（(]/)[0].trim() || result, tone };
}

/* ── 树构建 ── */

/** 从 /intel 快照构建「攻击目标 → 访问路径 → 端点 → 漏洞」树（纯函数，可单测）。 */
export function buildThreatTree(intel: ThreatIntelInput): ThreatNode {
  const endpoints = intel.endpoints || [];
  const steps = intel.attack_chain || [];
  const hypotheses = intel.hypotheses || [];
  const evidences = intel.evidence_records || [];

  // 端点按访问路径首段分组（跨主机合并，sub 里列出主机）
  const groups = new Map<string, { key: string; top: string; endpoints: ThreatEndpoint[] }>();
  for (const endpoint of endpoints) {
    const top = topLevelOf(endpoint.path || "/");
    const key = top;
    if (!groups.has(key)) groups.set(key, { key, top, endpoints: [] });
    groups.get(key)!.endpoints.push(endpoint);
  }
  // 组内按路径排序，保证树稳定
  for (const group of groups.values()) {
    group.endpoints.sort((a, b) =>
      (cleanEndpointPath(a.path || "/")).localeCompare(cleanEndpointPath(b.path || "/")) ||
      String(a.method || "").localeCompare(String(b.method || "")));
  }
  const groupOrder = [...groups.values()].sort((a, b) =>
    a.top === "/" ? 1 : b.top === "/" ? -1 : a.top.localeCompare(b.top));

  // 漏洞三级关联 → 记录每个端点挂到的步骤 + 未关联兜底
  const vulnsByEndpoint = new Map<string, ThreatChainStep[]>();
  const unassociated: ThreatChainStep[] = [];
  const endpointDetailIndex = new Map<string, ThreatEndpoint>();
  for (const endpoint of endpoints) if (endpoint.id) endpointDetailIndex.set(endpoint.id, endpoint);

  const attach = (endpoint: ThreatEndpoint, step: ThreatChainStep) => {
    if (!endpoint.id) return;
    const list = vulnsByEndpoint.get(endpoint.id) || [];
    if (!list.some((item) => item.timestamp === step.timestamp && item.objective === step.objective)) {
      list.push(step);
    }
    vulnsByEndpoint.set(endpoint.id, list);
  };

  // 显式构造 Map（数组 of tuple 的推断会把 key 类型退化成 union）
  const endpointById = new Map<string, ThreatEndpoint>();
  for (const endpoint of endpoints) {
    if (endpoint.id) endpointById.set(endpoint.id, endpoint);
  }

  for (const step of steps) {
    // ① 精确锚点（后端写入）：同一份报告抽出的端点 id，无需猜测
    const anchored = (step.endpoint_ids || [])
      .map((id) => endpointById.get(id))
      .filter((endpoint): endpoint is ThreatEndpoint => Boolean(endpoint));
    if (anchored.length) {
      anchored.forEach((endpoint) => attach(endpoint, step));
      continue;
    }
    // ② 路径 token 命中（旧任务/未锚定的报告）
    const byToken = endpointsByPathToken(step, endpoints);
    if (byToken.length) {
      byToken.forEach((endpoint) => attach(endpoint, step));
      continue;
    }
    // ③ 证据时间窗桥接
    const bridged = endpointsByEvidenceBridge(step, endpoints, evidences);
    if (bridged.endpoints.length) {
      bridged.endpoints.forEach((endpoint) => attach(endpoint, step));
      continue;
    }
    unassociated.push(step);
  }

  const vulnCountOf = (endpoint: ThreatEndpoint) =>
    (endpoint.id ? vulnsByEndpoint.get(endpoint.id) : undefined)?.length || 0;

  // 假设关联：① 陈述路径 token → 端点；② 支持/反对证据 ID 桥接；③ 未关联兜底组
  const hypsByEndpoint = new Map<string, ThreatHypothesis[]>();
  const unassociatedHyps: ThreatHypothesis[] = [];
  for (const hypothesis of hypotheses) {
    const matched = endpointsByHypothesis(hypothesis, endpoints);
    if (matched.length) {
      matched.forEach((endpoint) => {
        if (!endpoint.id) return;
        const list = hypsByEndpoint.get(endpoint.id) || [];
        if (!list.includes(hypothesis)) list.push(hypothesis);
        hypsByEndpoint.set(endpoint.id, list);
      });
    } else {
      unassociatedHyps.push(hypothesis);
    }
  }

  const evidenceById = new Map(evidences.filter((evidence) => evidence.id).map((evidence) => [evidence.id!, evidence]));

  // 组节点 → 端点叶 → 漏洞叶
  const groupNodes: ThreatNode[] = groupOrder.map((group) => {
    const hosts = [...new Set(group.endpoints.map((endpoint) =>
      `${endpoint.host || "?"}${endpoint.port ? `:${endpoint.port}` : ""}`))];
    const groupVulns = group.endpoints.reduce((sum, endpoint) => sum + vulnCountOf(endpoint), 0);
    const endpointNodes: ThreatNode[] = group.endpoints.map((endpoint) => {
      const path = cleanEndpointPath(endpoint.path || "/");
      const method = String(endpoint.method || "GET").toUpperCase();
      const status = endpoint.status;
      const vulns = endpoint.id ? vulnsByEndpoint.get(endpoint.id) || [] : [];
      const hyps = endpoint.id ? hypsByEndpoint.get(endpoint.id) || [] : [];
      const badges: ThreatBadge[] = [
        { text: method, tone: `method-${method}` },
        ...(status != null ? [{ text: String(status), tone: status < 300 ? "st-ok" : status < 400 ? "st-warn" : "st-err" }] : []),
        ...(vulns.length ? [{ text: `⚠ ${vulns.length}`, tone: "vuln" }] : []),
        ...(hyps.length ? [{ text: `? ${hyps.length}`, tone: "hypo" }] : []),
      ];
      return {
        id: `ep:${endpoint.id || path}`,
        type: "endpoint",
        label: path,
        sub: endpoint.title || `${endpoint.host || "?"}${endpoint.port ? `:${endpoint.port}` : ""}`,
        badges,
        children: [
          ...vulns.map((step, index) => makeVulnNode(step, index, [endpoint], evidenceById)),
          ...hyps.map((hyp, index) => makeHypothesisNode(hyp, index, [endpoint], evidenceById)),
        ],
        detail: {
          kind: "endpoint",
          endpoint,
          url: endpointUrl(endpoint),
          vulns,
          hypotheses: hyps,
          evidences: (endpoint.evidence_ids || [])
            .map((id) => evidenceById.get(id))
            .filter((evidence): evidence is ThreatEvidence => Boolean(evidence)),
        },
      };
    });
    return {
      id: `grp:${group.top}`,
      type: "group",
      label: group.top,
      sub: hosts.join(" · "),
      badges: [
        { text: `${group.endpoints.length} 端点`, tone: "count" },
        ...(groupVulns ? [{ text: `${groupVulns} 漏洞`, tone: "vuln" }] : []),
      ],
      children: endpointNodes,
      detail: {
        kind: "group",
        title: `访问路径 ${group.top}`,
        sub: hosts.join(" · "),
        endpoints: group.endpoints,
        vulns: group.endpoints.flatMap((endpoint) => endpoint.id ? vulnsByEndpoint.get(endpoint.id) || [] : []),
      },
    };
  });

  const children: ThreatNode[] = [...groupNodes];
  if (unassociated.length) {
    children.push({
      id: "grp:unassoc",
      type: "group",
      label: "未关联路径的漏洞",
      sub: "报告未指明访问路径，或该漏洞不依赖 HTTP 端点",
      badges: [{ text: `${unassociated.length} 项`, tone: "vuln" }],
      children: unassociated.map((step, index) => makeVulnNode(step, index, [], evidenceById)),
      detail: { kind: "group", title: "未关联路径的漏洞", endpoints: [], vulns: unassociated },
    });
  }
  if (unassociatedHyps.length) {
    children.push({
      id: "grp:hyps-unassoc",
      type: "group",
      label: "威胁假设（未关联路径）",
      sub: "陈述未指明访问路径，或针对本地文件/二进制等非 HTTP 面",
      badges: [{ text: `${unassociatedHyps.length} 项`, tone: "count" }],
      children: unassociatedHyps.map((hyp, index) =>
        makeHypothesisNode(hyp, index, [], evidenceById)),
      detail: {
        kind: "group", title: "威胁假设（未关联路径）",
        endpoints: [], vulns: [], hypotheses: unassociatedHyps,
      },
    });
  }

  // 等保判定（mlps 任务）单独成组
  const verdictNodes: ThreatNode[] = (intel.verdicts || []).map((fact, index) => {
    const parsed = parseVerdict(fact.content || "");
    const evidences = (fact.evidence_ids || [])
      .map((id) => evidenceById.get(id))
      .filter((evidence): evidence is ThreatEvidence => Boolean(evidence));
    return {
      id: `vd:${fact.id || index}`,
      type: "verdict",
      label: parsed ? parsed.unit : (fact.id || `判定 ${index + 1}`),
      sub: parsed ? parsed.verdict : String(fact.content || "").slice(0, 40),
      badges: parsed ? [{ text: parsed.verdict, tone: parsed.tone === "err" ? "st-err" : parsed.tone === "warn" ? "st-warn" : "st-ok" }] : [],
      children: [],
      detail: {
        kind: "verdict",
        fact,
        unit: parsed?.unit || "—",
        verdict: parsed?.verdict || String(fact.content || ""),
        evidences,
      },
    };
  });
  if (verdictNodes.length) {
    children.push({
      id: "grp:verdicts",
      type: "group",
      label: "测评判定（等保）",
      sub: "基线核查单元判定",
      badges: [{ text: `${verdictNodes.length} 项`, tone: "count" }],
      children: verdictNodes,
      detail: { kind: "group", title: "测评判定（等保）", endpoints: [], vulns: [] },
    });
  }

  return {
    id: "root",
    type: "group",
    label: "攻击目标",
    sub: String(intel.target || "—"),
    badges: [
      { text: `${endpoints.length} 端点`, tone: "count" },
      { text: `${steps.length} 攻击步骤`, tone: "count" },
      ...(hypotheses.length ? [{ text: `${hypotheses.length} 假设`, tone: "count" }] : []),
    ],
    children,
    detail: { kind: "group", title: "攻击目标", sub: String(intel.target || "—"), endpoints, vulns: steps },
  };
}

function makeHypothesisNode(
  hypothesis: ThreatHypothesis,
  index: number,
  endpoints: ThreatEndpoint[],
  evidenceById: Map<string, ThreatEvidence>,
): ThreatNode {
  const statement = String(hypothesis.statement || "").trim();
  const body = statement.replace(/^h\d+\s*[:：]\s*/i, "") || "（假设内容未写入）";
  const statusLabel = HYPOTHESIS_STATUS_LABELS[hypothesis.status || "proposed"]
    || hypothesis.status || "待验证";
  const resolve = (ids?: string[]) =>
    (ids || []).map((id) => evidenceById.get(id) ?? id);
  return {
    id: `hyp:${hypothesis.id || index}`,
    type: "hypothesis",
    label: body.slice(0, 30) + (body.length > 30 ? "…" : ""),
    sub: hypothesis.next_validation ? `下一步：${hypothesis.next_validation.slice(0, 30)}` : undefined,
    badges: [
      { text: statusLabel, tone: hypothesisStatusTone(hypothesis.status) },
      ...(endpoints.length ? [{ text: `${endpoints.length} 端点`, tone: "count" }] : []),
    ],
    children: [],
    detail: {
      kind: "hypothesis",
      hypothesis,
      statusLabel,
      statusTone: hypothesisStatusTone(hypothesis.status),
      endpoints,
      supporting: resolve(hypothesis.supporting_evidence),
      opposing: resolve(hypothesis.opposing_evidence),
    },
  };
}

function makeVulnNode(
  step: ThreatChainStep,
  index: number,
  endpoints: ThreatEndpoint[],
  evidenceById: Map<string, ThreatEvidence>,
): ThreatNode {
  const truncated = !!step.report && step.report.length >= REPORT_SUMMARY_LIMIT;
  const directEvidence = step.evidence_id
    ? evidenceById.get(step.evidence_id)
    : undefined;
  const bridge = directEvidence
    ? null
    : endpoints.length
      ? null
      : nearestAttackEvidence(step, [...evidenceById.values()]);
  const linkedEvidence = directEvidence
    ?? (endpoints.length
      ? (endpoints[0]?.evidence_ids || [])
        .map((id) => evidenceById.get(id))
        .find(Boolean) || null
      : null)
    ?? bridge
    ?? null;
  const verificationStatus = linkedEvidence?.verification?.status;
  const verificationLabel = verificationStatus
    ? VERIFICATION_STATUS_LABELS[verificationStatus] || verificationStatus
    : "";
  const label = step.cve || step.service || (step.objective || "漏洞利用").slice(0, 30);
  return {
    id: `vuln:${step.timestamp || ""}:${index}`,
    type: "vuln",
    label,
    sub: step.service && step.cve ? step.objective?.slice(0, 36) : undefined,
    badges: [
      ...(step.anchor_source
        ? [{ text: "锚定", tone: "count" }]
        : []),
      ...(verificationLabel
        ? [{ text: verificationLabel, tone: verificationStatusTone(verificationStatus) }]
        : []),
      ...(step.cve ? [{ text: step.cve, tone: "cve" }] : []),
      ...(endpoints.length ? [{ text: `${endpoints.length} 端点`, tone: "count" }] : []),
    ],
    children: [],
    detail: {
      kind: "vuln",
      step,
      truncated,
      evidence: linkedEvidence,
      endpoints,
    },
  };
}

/* ── Markdown 渲染（与 App.tsx 的 MarkdownContent 同构） ── */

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

/* ── 树列表面板 ── */

export function ThreatTreePanel({ root, onSelect }: {
  root: ThreatNode;
  onSelect: (node: ThreatNode) => void;
}) {
  const [collapsed, setCollapsed] = useState<Set<string>>(() => new Set());
  const toggle = (id: string) => {
    setCollapsed((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  return (
    <section className="dash-card dash-wide">
      <header>威胁模型树 <span className="dash-note">访问路径 → 路径下内容 → 漏洞 / 威胁假设；点击任意节点查看详情</span></header>
      <div className="threat-tree">
        <TreeNodeRow node={root} depth={0} collapsed={collapsed} toggle={toggle} onSelect={onSelect} />
      </div>
    </section>
  );
}

function TreeNodeRow({ node, depth, collapsed, toggle, onSelect }: {
  node: ThreatNode;
  depth: number;
  collapsed: Set<string>;
  toggle: (id: string) => void;
  onSelect: (node: ThreatNode) => void;
}) {
  const hasChildren = node.children.length > 0;
  const isCollapsed = collapsed.has(node.id);
  const openable = !!node.detail;
  return (
    <>
      <div
        className={`tt-row ${node.type === "group" ? "group" : ""} ${node.type === "vuln" || node.type === "verdict" ? "flagged" : ""}`}
        style={{ paddingLeft: depth * 18 + 4 }}
        role={openable ? "button" : undefined}
        tabIndex={openable ? 0 : undefined}
        onClick={() => {
          // 组行点击打开聚合详情；折叠交给行首 caret（自带 stopPropagation）
          if (node.detail) onSelect(node);
        }}
        onKeyDown={(event) => {
          if (event.key === "Enter" && node.detail) onSelect(node);
        }}
      >
        {node.type === "group" && hasChildren && (
          <button
            type="button"
            className="tt-caret"
            aria-label={isCollapsed ? "展开" : "折叠"}
            onClick={(event) => { event.stopPropagation(); toggle(node.id); }}
          >
            {isCollapsed ? <ChevronRight size={13} /> : <ChevronDown size={13} />}
          </button>
        )}
        {node.type !== "group" && <i className={`tt-dot ${node.type}`} />}
        <span className="tt-label" title={node.label}>{node.label}</span>
        {node.sub && <span className="tt-meta" title={node.sub}>{node.sub}</span>}
        {!!node.badges.length && (
          <span className="tt-badges">
            {node.badges.map((badge, index) => (
              <span key={index} className={`tt-badge ${badge.tone || ""}`}>{badge.text}</span>
            ))}
          </span>
        )}
      </div>
      {node.type === "group" && hasChildren && !isCollapsed && (
        <div className="tt-children">
          {node.children.map((child) => (
            <TreeNodeRow
              key={child.id}
              node={child}
              depth={depth + 1}
              collapsed={collapsed}
              toggle={toggle}
              onSelect={onSelect}
            />
          ))}
        </div>
      )}
    </>
  );
}

/* ── 思维导图面板（SVG，节点可点击） ── */

const GRAPH_GROUP_CAP = 10;
const GRAPH_CHILD_CAP = 8;

type GraphNode = {
  node: ThreatNode;
  x: number;
  y: number;
};

export function ThreatGraphPanel({ root, onSelect }: {
  root: ThreatNode;
  onSelect: (node: ThreatNode) => void;
}) {
  const layout = useMemo(() => {
    const groups = root.children.slice(0, GRAPH_GROUP_CAP);
    const nodes: GraphNode[] = [];
    const edges: { from: GraphNode; to: GraphNode }[] = [];
    const NODE_H = 48;
    const CHILD_STEP = 52;
    let cursor = 40;
    const groupNodes: GraphNode[] = [];
    for (const group of groups) {
      const children = group.children.slice(0, GRAPH_CHILD_CAP);
      const hidden = Math.max(0, group.children.length - GRAPH_CHILD_CAP);
      const leaves = hidden
        ? [...children, { ...group, id: `${group.id}:more`, type: "more" as const, label: `+${hidden} 更多`, children: [], badges: [], detail: { kind: "more" as const, title: group.label, hiddenCount: hidden } }]
        : children;
      const span = Math.max(NODE_H + 16, leaves.length * CHILD_STEP);
      const groupY = cursor + span / 2;
      const groupGraphNode: GraphNode = { node: group, x: 330, y: groupY };
      groupNodes.push(groupGraphNode);
      leaves.forEach((child, index) => {
        const childNode: GraphNode = { node: child, x: 620, y: cursor + index * CHILD_STEP + CHILD_STEP / 2 };
        nodes.push(childNode);
        edges.push({ from: groupGraphNode, to: childNode });
      });
      cursor += span + 18;
    }
    const height = Math.max(300, cursor + 30);
    const rootNode: GraphNode = { node: root, x: 40, y: height / 2 };
    for (const groupNode of groupNodes) edges.push({ from: rootNode, to: groupNode });
    return { nodes: [rootNode, ...groupNodes, ...nodes], edges, width: 840, height };
  }, [root]);

  // 与资产拓扑同款交互：滚轮以光标为锚点缩放、拖拽平移、工具条重置
  const { svgRef, view, handlers, zoomAt, reset, dragMoved, transform } = useSvgZoomPan({
    width: layout.width,
    height: layout.height,
  });

  return (
    <section className="dash-card dash-wide">
      <header>威胁模型思维导图 <span className="dash-note">滚轮缩放 · 拖拽平移 · 点击节点查看详情（每组最多 8 项，全部内容请切树列表）</span></header>
      <div className="graph-canvas threat-graph-canvas">
        <ZoomControls k={view.k} zoomAt={zoomAt} reset={reset} />
        <svg
          ref={svgRef}
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          className="graph-svg topo-svg"
          {...handlers}
        >
          <g transform={transform}>
          {layout.edges.map((edge, index) => {
            const x1 = edge.from.x + 200, y1 = edge.from.y;
            const x2 = edge.to.x - 6, y2 = edge.to.y;
            return <path key={index}
              d={`M ${x1} ${y1} C ${x1 + 70} ${y1}, ${x2 - 70} ${y2}, ${x2} ${y2}`}
              fill="none" stroke="var(--line)" strokeWidth={1.5} opacity={0.8} />;
          })}
          {layout.nodes.map((entry) => {
            return (
              <g key={entry.node.id}
                transform={`translate(${entry.x}, ${entry.y - 24})`}
                className={`graph-node ${entry.node.type} ${entry.node.detail ? "clickable" : ""}`}
                onClick={() => {
                  // 拖拽过程中不触发节点点击（与资产拓扑一致）
                  if (dragMoved()) return;
                  if (entry.node.detail) onSelect(entry.node);
                }}>
                <title>{`${entry.node.label}${entry.node.sub ? ` — ${entry.node.sub}` : ""}`}</title>
                <rect width={200} height={48} rx={7} />
                <text x={12} y={21}>{entry.node.label.slice(0, 24)}</text>
                <text x={12} y={38} className="node-sub">
                  {(entry.node.sub || entry.node.badges.map((badge) => badge.text).join(" · ")).slice(0, 30)}
                </text>
              </g>
            );
          })}
          </g>
        </svg>
      </div>
    </section>
  );
}

/* ── 详情弹窗 ── */

function formatTime(value?: string): string {
  return String(value || "").slice(0, 19).replace("T", " ");
}

export function ThreatDetailDialog({ node, onClose }: {
  node: ThreatNode | null;
  onClose: () => void;
}) {
  const detail = node?.detail;
  return (
    <Dialog.Root open={!!node} onOpenChange={(open) => !open && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="overlay" />
        <Dialog.Content className="modal threat-detail-modal">
          <header className="mission-context-header">
            <div>
              <Dialog.Title>{detailTitle(node)}</Dialog.Title>
              <Dialog.Description>{detailSubtitle(node)}</Dialog.Description>
            </div>
            <Dialog.Close className="icon-button" aria-label="关闭详情">
              <X size={17} />
            </Dialog.Close>
          </header>
          <div className="threat-detail-body">
            {detail?.kind === "endpoint" && <EndpointDetail detail={detail} />}
            {detail?.kind === "vuln" && <VulnDetail detail={detail} />}
            {detail?.kind === "hypothesis" && <HypothesisDetail detail={detail} />}
            {detail?.kind === "verdict" && <VerdictDetail detail={detail} />}
            {detail?.kind === "group" && <GroupDetail detail={detail} />}
            {detail?.kind === "more" && (
              <p className="mini muted">思维导图每组最多显示 8 项，还有 {detail.hiddenCount} 项未展示；请切换「树列表」查看全部。</p>
            )}
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function detailTitle(node: ThreatNode | null): string {
  const detail = node?.detail;
  if (detail?.kind === "endpoint") return `${detail.endpoint.method || "GET"} ${node!.label}`;
  if (detail?.kind === "vuln") return detail.step.cve || "漏洞利用步骤";
  if (detail?.kind === "hypothesis") return "威胁假设";
  if (detail?.kind === "verdict") return `测评判定 · ${detail.unit}`;
  if (detail?.kind === "more") return "未展示项";
  return node?.detail?.kind === "group" ? node.detail.title : node?.label || "详情";
}

function detailSubtitle(node: ThreatNode | null): string {
  const detail = node?.detail;
  if (detail?.kind === "endpoint") return detail.url;
  if (detail?.kind === "vuln") return detail.step.objective || "攻击步骤报告";
  if (detail?.kind === "hypothesis") return String(detail.hypothesis.statement || "");
  if (detail?.kind === "verdict") return detail.verdict;
  if (detail?.kind === "more") return `组 ${detail.title} 的剩余子项`;
  return detail?.kind === "group" ? (detail.sub || "") : "";
}

function EndpointDetail({ detail }: { detail: Extract<ThreatDetail, { kind: "endpoint" }> }) {
  const { endpoint, url, vulns, evidences } = detail;
  return (
    <>
      <section className="td-section">
        <span className="td-url">{url}</span>
      </section>
      <section className="td-section">
        <h3>观测信息</h3>
        <div className="td-meta">
          <span>状态码</span><b>{endpoint.status ?? "—"}</b>
          <span>标题</span><b>{endpoint.title || "—"}</b>
          <span>参数</span><b>{endpoint.params?.length ? endpoint.params.join("、") : "—"}</b>
          <span>来源</span><b>{endpoint.source || "—"}</b>
          <span>首次发现</span><b>{formatTime(endpoint.first_seen)}</b>
          <span>最近活动</span><b>{formatTime(endpoint.last_seen)}</b>
        </div>
      </section>
      <section className="td-section">
        <h3>关联漏洞 <span className="mini muted">（{vulns.length}）</span></h3>
        {vulns.length ? vulns.map((step, index) => (
          <div key={index} className="td-line">
            {step.cve ? <span className="tt-badge cve">{step.cve}</span> : null}
            <b>{step.service || "漏洞利用"}</b>
            <small>{(step.objective || "").slice(0, 60)}</small>
          </div>
        )) : <p className="mini muted">暂无关联到该端点的漏洞记录。</p>}
      </section>
      <section className="td-section">
        <h3>关联威胁假设 <span className="mini muted">（{detail.hypotheses.length}）</span></h3>
        {detail.hypotheses.length ? detail.hypotheses.map((hyp, index) => (
          <div key={hyp.id || index} className="td-line">
            <span className={`tt-badge ${hypothesisStatusTone(hyp.status)}`}>
              {HYPOTHESIS_STATUS_LABELS[hyp.status || "proposed"] || hyp.status || "待验证"}
            </span>
            <b>{String(hyp.statement || "").replace(/^h\d+\s*[:：]\s*/i, "").slice(0, 60)}</b>
          </div>
        )) : <p className="mini muted">暂无关联到该端点的威胁假设。</p>}
      </section>
      <section className="td-section">
        <h3>证据 <span className="mini muted">（{evidences.length}）</span></h3>
        {evidences.length ? evidences.map((evidence) => (
          <details key={evidence.id} className="td-evidence">
            <summary><code>{evidence.id}</code><span>{evidence.source || "—"}</span><i>{evidence.kind || "—"}</i></summary>
            <div className="td-report agent-body"><MarkdownContent>{evidence.summary || "（无摘要）"}</MarkdownContent></div>
          </details>
        )) : <p className="mini muted">该端点没有登记证据引用。</p>}
      </section>
    </>
  );
}

function VulnDetail({ detail }: { detail: Extract<ThreatDetail, { kind: "vuln" }> }) {
  const { step, truncated, evidence, endpoints } = detail;
  const verification = evidence?.verification;
  const verificationStatus = verification?.status;
  const verificationLabel = verificationStatus
    ? VERIFICATION_STATUS_LABELS[verificationStatus] || verificationStatus
    : "";
  return (
    <>
      <section className="td-section">
        <div className="td-meta">
          <span>CVE</span><b>{step.cve || "未标注"}</b>
          <span>服务</span><b>{step.service || "—"}</b>
          <span>时间</span><b>{formatTime(step.timestamp)}</b>
          <span>关联端点</span><b>{endpoints.length ? endpoints.map((endpoint) => cleanEndpointPath(endpoint.path || "/")).join("、") : "未关联路径"}</b>
          <span>验证</span>
          <b>{verificationLabel
            ? <span className={`tt-badge ${verificationStatusTone(verificationStatus)}`}>{verificationLabel}</span>
            : "未关联证据"}</b>
        </div>
        {verificationStatus && verificationStatus !== "verified" && (
          <p className="mini muted">
            未通过独立重放的发现不能作为成功漏洞；请复核 PoC 或补 expected 后重试。
          </p>
        )}
      </section>
      <section className="td-section">
        <h3>攻击报告</h3>
        {truncated && (
          <p className="mini muted">该报告为时间线摘要（≤{REPORT_SUMMARY_LIMIT} 字符）；更完整的内容见下方关联证据报告。</p>
        )}
        <div className="td-report agent-body">
          <MarkdownContent>{step.report || "（无报告内容）"}</MarkdownContent>
        </div>
      </section>
      <section className="td-section">
        <h3>关联证据报告</h3>
        {evidence ? (
          <div className="td-report agent-body">
            <small className="mini muted">{evidence.id} · {evidence.source || "—"} · {formatTime(evidence.created_at)}</small>
            <MarkdownContent>{evidence.summary || "（无摘要）"}</MarkdownContent>
            {verification?.detail && (
              <p className="mini muted">验证详情：{verification.detail}</p>
            )}
            {verification?.replay_command && (
              <pre className="mini muted" style={{ whiteSpace: "pre-wrap" }}>{verification.replay_command}</pre>
            )}
          </div>
        ) : (
          <p className="mini muted">未找到同轮登记的 attack_report 证据（旧任务或时间窗之外）。</p>
        )}
      </section>
    </>
  );
}

function HypothesisDetail({ detail }: { detail: Extract<ThreatDetail, { kind: "hypothesis" }> }) {
  const { hypothesis, statusLabel, statusTone, endpoints, supporting, opposing } = detail;
  const evidenceList = (items: (ThreatEvidence | string)[], emptyText: string) => {
    if (!items.length) return <p className="mini muted">{emptyText}</p>;
    return items.map((item, index) => {
      if (!item || typeof item !== "object") {
        return <div key={index} className="td-line"><b>{String(item)}</b></div>;
      }
      const evidence = item as ThreatEvidence;
      const status = evidence.verification?.status;
      return (
        <details key={evidence.id || index} className="td-evidence">
          <summary>
            <code>{evidence.id}</code>
            <span>{evidence.source || "—"}</span>
            <i>{evidence.kind || "—"}</i>
            {status && (
              <span className={`tt-badge ${verificationStatusTone(status)}`}>
                {VERIFICATION_STATUS_LABELS[status] || status}
              </span>
            )}
          </summary>
          <div className="td-report agent-body">
            <MarkdownContent>{evidence.summary || "（无摘要）"}</MarkdownContent>
          </div>
        </details>
      );
    });
  };
  return (
    <>
      <section className="td-section">
        <div className="td-meta">
          <span>状态</span>
          <b><span className={`tt-badge ${statusTone}`}>{statusLabel}</span></b>
          <span>置信度</span>
          <b>{hypothesis.confidence != null ? `${Math.round(hypothesis.confidence * 100)}%` : "—"}</b>
          <span>关联端点</span>
          <b>{endpoints.length
            ? endpoints.map((endpoint) => cleanEndpointPath(endpoint.path || "/")).join("、")
            : "未关联路径"}</b>
        </div>
      </section>
      <section className="td-section">
        <h3>假设陈述</h3>
        <div className="td-report agent-body">
          <MarkdownContent>{String(hypothesis.statement || "（假设内容未写入）")}</MarkdownContent>
        </div>
      </section>
      {hypothesis.next_validation ? (
        <section className="td-section">
          <h3>下一步验证</h3>
          <div className="td-report agent-body">
            <MarkdownContent>{hypothesis.next_validation}</MarkdownContent>
          </div>
        </section>
      ) : null}
      <section className="td-section">
        <h3>支持证据 <span className="mini muted">（{supporting.length}）</span></h3>
        {evidenceList(supporting, "该假设暂无支持证据引用。")}
      </section>
      <section className="td-section">
        <h3>反对证据 <span className="mini muted">（{opposing.length}）</span></h3>
        {evidenceList(opposing, "该假设暂无反对证据引用。")}
      </section>
    </>
  );
}

function VerdictDetail({ detail }: { detail: Extract<ThreatDetail, { kind: "verdict" }> }) {
  const { fact, unit, verdict, evidences } = detail;
  return (
    <>
      <section className="td-section">
        <div className="td-meta">
          <span>核查单元</span><b>{unit}</b>
          <span>判定</span><b>{verdict}</b>
          <span>来源</span><b>{fact.source || "—"}</b>
          <span>置信度</span><b>{fact.confidence != null ? `${Math.round(fact.confidence * 100)}%` : "—"}</b>
          <span>时间</span><b>{formatTime(fact.created_at)}</b>
        </div>
      </section>
      <section className="td-section">
        <h3>判定原文</h3>
        <div className="td-report agent-body"><MarkdownContent>{fact.content || "（无内容）"}</MarkdownContent></div>
      </section>
      <section className="td-section">
        <h3>证据 <span className="mini muted">（{evidences.length}）</span></h3>
        {evidences.length ? evidences.map((evidence) => (
          <details key={evidence.id} className="td-evidence">
            <summary><code>{evidence.id}</code><span>{evidence.source || "—"}</span></summary>
            <div className="td-report agent-body"><MarkdownContent>{evidence.summary || "（无摘要）"}</MarkdownContent></div>
          </details>
        )) : <p className="mini muted">该判定没有登记证据引用。</p>}
      </section>
    </>
  );
}

function GroupDetail({ detail }: { detail: Extract<ThreatDetail, { kind: "group" }> }) {
  const hypotheses = detail.hypotheses || [];
  return (
    <>
      {detail.endpoints.length ? (
        <section className="td-section">
          <h3>端点 <span className="mini muted">（{detail.endpoints.length}）</span></h3>
          {detail.endpoints.map((endpoint) => (
            <div key={endpoint.id} className="td-line">
              <span className={`tt-badge method-${String(endpoint.method || "GET").toUpperCase()}`}>{String(endpoint.method || "GET").toUpperCase()}</span>
              <b>{cleanEndpointPath(endpoint.path || "/")}</b>
              <small>{endpoint.title || `${endpoint.host || "?"}${endpoint.port ? `:${endpoint.port}` : ""}`}</small>
            </div>
          ))}
        </section>
      ) : null}
      {detail.vulns.length ? (
        <section className="td-section">
          <h3>漏洞 <span className="mini muted">（{detail.vulns.length}）</span></h3>
          {detail.vulns.map((step, index) => (
            <div key={index} className="td-line">
              {step.cve ? <span className="tt-badge cve">{step.cve}</span> : null}
              <b>{step.service || "漏洞利用"}</b>
              <small>{(step.objective || "").slice(0, 60)}</small>
            </div>
          ))}
        </section>
      ) : null}
      {hypotheses.length ? (
        <section className="td-section">
          <h3>威胁假设 <span className="mini muted">（{hypotheses.length}）</span></h3>
          {hypotheses.map((hyp, index) => (
            <div key={hyp.id || index} className="td-line">
              <span className={`tt-badge ${hypothesisStatusTone(hyp.status)}`}>
                {HYPOTHESIS_STATUS_LABELS[hyp.status || "proposed"] || hyp.status || "待验证"}
              </span>
              <b>{String(hyp.statement || "").replace(/^h\d+\s*[:：]\s*/i, "").slice(0, 60)}</b>
            </div>
          ))}
        </section>
      ) : null}
      {!detail.endpoints.length && !detail.vulns.length && !hypotheses.length && (
        <p className="mini muted"><FileText size={13} /> 该组暂无端点与漏洞记录。</p>
      )}
    </>
  );
}
