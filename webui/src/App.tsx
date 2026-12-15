import { FormEvent, memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import {
  Bot,
  ArrowDown,
  ArrowUp,
  BrainCircuit,
  CheckCircle2,
  ChevronDown,
  CircleDot,
  ClipboardList,
  Coins,
  Crosshair,
  Database,
  FlaskConical,
  FileDown,
  FileSearch,
  FileText,
  GitBranch,
  LogOut,
  LoaderCircle,
  Moon,
  Network,
  PackageOpen,
  Plus,
  Upload,
  Search,
  Send,
  ShieldAlert,
  RotateCcw,
  RefreshCw,
  Sparkles,
  Square,
  Sun,
  Swords,
  Terminal,
  Trash2,
  UserCog,
  Wrench,
  X,
  Zap,
} from "lucide-react";
import { toast } from "sonner";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { accountStream, api, auth, Event, ManagedProvider, ModelApiConfig, ModelApiConfigInput, ModelProviderOption, PlatformUsageSummary, ProviderCatalogEntry, PythonEnvironmentStatus, Session, stream, SystemUser, ToolStatus } from "./api";
import { DashboardView, AssetsView, ThreatsView, MappingView, C2View, ReportsView, NavRail, sessionLightClass, type IntelView } from "./IntelViews";
import { ProviderWizardDialog } from "./ProviderWizard";
import UserSettingsPage, { AgentSettingsView, UsageDayPicker, UsageGroupTable, UsageStatCards } from "./UserSettings";
import OnboardingWizard, { onboardingResumeStep } from "./OnboardingWizard";
import lightLogo from "./logo2.png";
import darkLogo from "./logored.png";

type ThemeMode = "light" | "dark" | "liquid";

// Safari/WebKit 检测：注入 data-safari，供 CSS 做平衡降级（规避 SVG 折射、filter 动画等昂贵路径）
if (typeof document !== "undefined") {
  const ua = navigator.userAgent;
  const isSafari =
    /Safari/.test(ua) &&
    /AppleWebKit/.test(ua) &&
    !/Chrome|CriOS|Chromium|Edg|OPR|FxiOS/i.test(ua);
  if (isSafari) document.documentElement.dataset.safari = "1";
}

const liquidDisplacementMap = `data:image/svg+xml,${encodeURIComponent(`
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 200">
  <defs>
    <radialGradient id="lens" cx="50%" cy="45%" r="72%">
      <stop offset="0" stop-color="#8a8a8a"/>
      <stop offset=".5" stop-color="#808080"/>
      <stop offset=".72" stop-color="#f0a26b"/>
      <stop offset=".88" stop-color="#f6c08c"/>
      <stop offset="1" stop-color="#fff2e2"/>
    </radialGradient>
    <linearGradient id="sweep" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#f2b076"/>
      <stop offset=".4" stop-color="#808080"/>
      <stop offset=".7" stop-color="#e8965f"/>
      <stop offset="1" stop-color="#fff8f0"/>
    </linearGradient>
  </defs>
  <rect width="320" height="200" fill="#808080"/>
  <rect width="320" height="200" fill="url(#lens)" opacity=".78"/>
  <rect width="320" height="200" fill="url(#sweep)" opacity=".30"/>
</svg>
`)}`;

function LiquidGlassLayer() {
  const sceneRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const scene = sceneRef.current;
    if (!scene) return;
    // 射灯追踪指针：rAF 节流写入 CSS 变量，位移平滑交给 CSS transition
    let raf = 0;
    let tx = window.innerWidth / 2;
    let ty = window.innerHeight * 0.4;
    const apply = () => {
      raf = 0;
      scene.style.setProperty("--px", `${tx}px`);
      scene.style.setProperty("--py", `${ty}px`);
    };
    const onPointerMove = (e: PointerEvent) => {
      if (
        document.visibilityState !== "visible" ||
        document.documentElement.dataset.theme !== "liquid"
      ) return;
      tx = e.clientX;
      ty = e.clientY;
      if (!raf) raf = requestAnimationFrame(apply);
    };
    window.addEventListener("pointermove", onPointerMove);
    return () => {
      window.removeEventListener("pointermove", onPointerMove);
      if (raf) cancelAnimationFrame(raf);
    };
  }, []);
  return (
    <div className="liquid-scene" aria-hidden="true" ref={sceneRef}>
      <div className="pointer-glow" />
      <svg className="liquid-filter" width="0" height="0">
        <defs>
          <filter id="liquid-refraction" colorInterpolationFilters="sRGB">
            <feImage
              href={liquidDisplacementMap}
              width="100%"
              height="100%"
              preserveAspectRatio="none"
              result="liquid-map"
            />
            <feDisplacementMap
              in="SourceGraphic"
              in2="liquid-map"
              scale="42"
              xChannelSelector="R"
              yChannelSelector="G"
            />
          </filter>
          <filter id="liquid-refraction-soft" colorInterpolationFilters="sRGB">
            <feImage
              href={liquidDisplacementMap}
              width="100%"
              height="100%"
              preserveAspectRatio="none"
              result="liquid-map-soft"
            />
            <feDisplacementMap
              in="SourceGraphic"
              in2="liquid-map-soft"
              scale="18"
              xChannelSelector="R"
              yChannelSelector="G"
            />
          </filter>
          <filter id="liquid-chromatic" x="-6%" y="-6%" width="112%" height="112%" colorInterpolationFilters="sRGB">
            <feColorMatrix
              in="SourceGraphic"
              type="matrix"
              values="1 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 0 1 0"
              result="chroma-r"
            />
            <feColorMatrix
              in="SourceGraphic"
              type="matrix"
              values="0 0 0 0 0  0 1 0 0 0  0 0 0 0 0  0 0 0 1 0"
              result="chroma-g"
            />
            <feColorMatrix
              in="SourceGraphic"
              type="matrix"
              values="0 0 0 0 0  0 0 0 0 0  0 0 1 0 0  0 0 0 1 0"
              result="chroma-b"
            />
            <feOffset in="chroma-r" dx="-1.6" dy="0" result="chroma-r2" />
            <feOffset in="chroma-b" dx="1.6" dy="0" result="chroma-b2" />
            <feBlend in="chroma-g" in2="chroma-r2" mode="screen" result="chroma-gr" />
            <feBlend in="chroma-gr" in2="chroma-b2" mode="screen" />
          </filter>
        </defs>
      </svg>
    </div>
  );
}

type Mission = Record<string, unknown> & {
  plan_items?: PlanItem[];
  findings?: unknown[];
  flag?: string;
  goal?: string;
  phase?: string;
  exploitation_approved?: boolean;
  exploitation_approval_status?: string;
  exploitation_approval_decision?: string;
  exploitation_approval_requested_at?: string;
  exploitation_approval_resolved_at?: string;
  mission_mode?: string;
  containment_approved?: boolean;
  containment_actions?: unknown[];
  token_usage?: {
    session_id?: string; calls?: number;
    input_tokens?: number; output_tokens?: number; total_tokens?: number;
  };
  category_decision?: { primary?: string; secondary?: string[]; confidence?: number };
  declared_scope?: Record<string, unknown>;
  authorized_scope?: Record<string, unknown>;
  scope_approval_status?: string;
  scope_approval_decision?: string;
  report_available?: boolean;
  report_url?: string;
  markdown_available?: boolean;
  markdown_url?: string;
  provider?: string;
  model?: string;
  model_level?: string;
  model_name?: string;
  hypotheses?: HypothesisView[];
  active_hypothesis?: HypothesisView | null;
  evidence_records?: EvidenceView[];
  attempts?: unknown[];
};
type EvidenceView = {
  id?: string;
  source?: string;
  kind?: string;
  summary?: string;
  artifact?: string;
  category?: string;
  confidence?: number;
  created_at?: string;
  verification?: {
    status?: string;
    replay_command?: string;
    verified_at?: string;
    detail?: string;
  } | null;
};
type HypothesisView = {
  id?: string;
  statement?: string;
  status?: string;
  confidence?: number;
  supporting_evidence?: string[];
  opposing_evidence?: string[];
  related_actions?: string[];
  next_validation?: string;
  updated_at?: string;
};
type AttackOption = {
  id: string;
  title: string;
  risk: string;
  summary: string;
  steps: string[];
};
type OutgoingMessage = {
  sessionId: string;
  content: string;
  clientId: string;
};
type PlanItem = {
  id: string;
  content: string;
  phase: string;
  status: string;
  evidence?: string;
  expert?: string;
  origin?: string;
};

const HYPOTHESIS_STATUS: Record<string, string> = {
  proposed: "待验证",
  testing: "验证中",
  supported: "证据支持",
  weakened: "证据减弱",
  rejected: "已排除",
  confirmed: "已确认",
};

function activeHypothesisOf(mission: Mission): HypothesisView | null {
  if (mission.active_hypothesis && typeof mission.active_hypothesis === "object")
    return mission.active_hypothesis;
  const hypotheses = Array.isArray(mission.hypotheses) ? mission.hypotheses : [];
  const active = hypotheses.filter(
    (item) => !["rejected", "confirmed"].includes(String(item.status || "")),
  );
  return (
    [...active].reverse().find((item) => item.status === "testing") ||
    active[active.length - 1] ||
    null
  );
}
const AGENTS: Record<
  string,
  {
    label: string;
    expert: string;
    icon: typeof Bot;
    tone: string;
    role: string;
  }
> = {
  Brain: {
    label: "战略总参谋",
    expert: "Sophia - 战略规划专家",
    icon: BrainCircuit,
    tone: "brain",
    role: "战略规划",
  },
  Recon: { label: "网络侦察", expert: "Ethan - 网络侦察专家", icon: Network, tone: "recon", role: "情报采集" },
  ArtifactTriage: {
    label: "文件研判",
    expert: "Iris - 文件分析专家",
    icon: FlaskConical,
    tone: "analysis",
    role: "静态分析",
  },
  Analysis: {
    label: "漏洞研判",
    expert: "Nora - 漏洞研判专家",
    icon: FlaskConical,
    tone: "analysis",
    role: "证据分析",
  },
  Attack: { label: "验证专家", expert: "Mike - WEB渗透专家", icon: Swords, tone: "attack", role: "授权验证" },
  Blade: {
    label: "快速指挥官",
    expert: "Blade - 快速行动指挥官",
    icon: Zap,
    tone: "orchestrator",
    role: "快速调度",
  },
  Orchestrator: {
    label: "行动指挥",
    expert: "Alex - 行动指挥专家",
    icon: Crosshair,
    tone: "orchestrator",
    role: "阶段调度",
  },
  Summary: {
    label: "报告总结",
    expert: "Mia - 对话总结与报告专家",
    icon: ClipboardList,
    tone: "analysis",
    role: "总结归档",
  },
  Reserve: {
    label: "逆向专家",
    expert: "Ryan - 逆向程序专家",
    icon: Terminal,
    tone: "analysis",
    role: "二进制分析",
  },
  system: {
    label: "系统",
    expert: "系统事件",
    icon: ShieldAlert,
    tone: "system",
    role: "任务事件",
  },
  user: { label: "操作员", expert: "授权操作员", icon: Bot, tone: "user", role: "人工指令" },
};

const EXPERT_HINTS: [RegExp, keyof typeof AGENTS][] = [
  [/Sophia|战略规划/, "Brain"],
  [/Blade|快速行动指挥官/, "Blade"],
  [/Alex|行动指挥/, "Orchestrator"],
  [/Mia|对话总结|报告专家/, "Summary"],
  [/Ethan|网络侦察/, "Recon"],
  [/Iris|文件分析|数字取证/, "ArtifactTriage"],
  [/Nora|漏洞研判/, "Analysis"],
  [/Mike|Victor|Alice|Morgan|Taylor|Olivia|Ada|渗透专家|利用专家|安全验证/, "Attack"],
  [/Ryan|逆向程序|逆向利用/, "Reserve"],
];
function safeEvent(value: unknown): Event {
  return value && typeof value === "object"
    ? (value as Event)
    : {
        event_type: "message",
        agent_name: "system",
        content: String(value ?? ""),
      };
}
function payloadOf(event: Event): Record<string, unknown> {
  if (event.payload && typeof event.payload === "object") return event.payload;
  if (typeof event.content === "string" && event.content.trim().startsWith("{"))
    try {
      const value = JSON.parse(event.content);
      return value && typeof value === "object" ? value : {};
    } catch {}
  return {};
}
function dataOf(event: Event): Record<string, unknown> {
  return { ...event, ...payloadOf(event) };
}
function kindOf(event: Event) {
  return String(event.event_type || event.type || "message");
}
function agentOf(value: unknown) {
  const event = safeEvent(value),
    raw =
      event.agent_name ||
      event.agent ||
      (kindOf(event) === "user_message" ? "user" : "system"),
    name = String(raw || "system");
  const direct = AGENTS[name];
  if (direct) return { name, agentKey: name, ...direct };
  const expertKey = EXPERT_HINTS.find(([pattern]) => pattern.test(name))?.[1];
  if (expertKey) return { name, agentKey: expertKey, ...AGENTS[expertKey] };
  const key = Object.keys(AGENTS).find((item) =>
    name.toLowerCase().includes(item.toLowerCase()),
  );
  return key
    ? { name, agentKey: key, ...AGENTS[key] }
    : { name, agentKey: name, label: name, expert: name, icon: Bot, tone: "system", role: "智能体" };
}
function eventText(value: unknown) {
  const event = safeEvent(value);
  const data = dataOf(event);
  if (
    typeof event.content === "string" &&
    !event.content.trim().startsWith("{")
  )
    return event.content;
  return String(
    data.full_text ||
      data.delta ||
      data.message ||
      data.reason ||
      event.content ||
      "",
  );
}

function eventRenderKey(event: Event, fallbackIndex: number) {
  const data = dataOf(event);
  return String(
    event.client_id ||
      event._streamKey ||
      data.block_id ||
      data.tool_call_id ||
      data.source_id ||
      event.seq ||
      `${kindOf(event)}:${String(event.agent_name || event.agent || "system")}:${fallbackIndex}`,
  );
}

const TOOL_LABELS: Record<string, string> = {
  scoped_shell: "安全执行命令",
  dispatch_recon: "调度侦察智能体",
  dispatch_attack: "调度验证智能体",
  analysis: "漏洞研判",
  cve_search: "检索 CVE 情报",
  request_exploitation_approval: "请求人工审批",
  ocr_image: "Tesseract OCR 文字识别",
  view_mission_state: "查看任务状态",
  complete_mission: "结束任务",
  AddPlan: "添加计划",
  UpdatePlan: "更新计划",
  DeletePlan: "删除计划",
  ListPlan: "查看计划",
};

export type EventStore = {
  sessionId: string;
  items: Event[];
  toolItems: Event[];
  streamIndex: Map<string, number>;
  familyIndex: Map<string, number>;
  toolIndex: Map<string, number>;
  toolListIndex: Map<string, number>;
};

export function emptyEventStore(sessionId = ""): EventStore {
  return {
    sessionId,
    items: [],
    toolItems: [],
    streamIndex: new Map(),
    familyIndex: new Map(),
    toolIndex: new Map(),
    toolListIndex: new Map(),
  };
}

function cloneEventStore(store: EventStore): EventStore {
  return {
    sessionId: store.sessionId,
    items: [...store.items],
    toolItems: [...store.toolItems],
    streamIndex: new Map(store.streamIndex),
    familyIndex: new Map(store.familyIndex),
    toolIndex: new Map(store.toolIndex),
    toolListIndex: new Map(store.toolListIndex),
  };
}

/** 纯元数据事件：不进对话流。
 *
 * - plan_updated / target_info：进计划面板与任务条，本就不该出现为消息；
 * - tool_result_summary：旧版补位事件（尾 300 字），已被 tool_result 合并进
 *   工具条目取代；它 agent_name 为空、内容是 JSON，会被当成 system 事件
 *   渲染成「任务状态已更新」——长任务里每次工具调用刷一条，实测刷屏；
 * - endpoint_updated：资产测绘视图单独订阅；
 * - agent_reply_started/finished：生命周期标记，无展示语义。
 */
const NON_CONVERSATION_EVENTS = new Set([
  "plan_updated",
  "target_info",
  "tool_result_summary",
  "endpoint_updated",
  "agent_reply_started",
  "agent_reply_finished",
]);

export function mergeEventInto(store: EventStore, value: Event): void {
  const event = safeEvent(value);
  const kind = kindOf(event);
  const data = dataOf(event);
  const agent = agentOf(event).name;
  const family =
    kind === "stream_snapshot"
      ? String(data.stream_type || "text")
      : kind.startsWith("thinking_")
        ? "thinking"
        : "text";
  const explicitStreamKey =
    data.block_id || data.reply_id || data._streamKey || event._streamKey;
  const streamKey = String(explicitStreamKey || `${agent}:${family}`);
  const familyKey = `${agent}:${family}`;

  if (NON_CONVERSATION_EVENTS.has(kind)) return;

  // 已归并的 EventStore 在操作员发送状态更新等低频场景会重建索引；
  // 重建时必须重新登记仍在流式输出的块，后续 delta 才能 O(1) 命中。
  if (["text_stream", "thinking_stream"].includes(kind)) {
    const index = store.items.length;
    store.items.push({ ...event, _streamKey: streamKey, _family: family });
    store.streamIndex.set(streamKey, index);
    store.familyIndex.set(familyKey, index);
    return;
  }

  if (kind === "stream_snapshot") {
    const index =
      store.streamIndex.get(streamKey) ??
      (!explicitStreamKey ? store.familyIndex.get(familyKey) : undefined) ??
      -1;
    const snapshot: Event = {
      ...event,
      event_type: `${family}_stream`,
      content: String(data.full_text || data.content || ""),
      _streamKey: streamKey,
      _family: family,
    };
    if (index < 0) {
      if (!snapshot.content) return;
      const nextIndex = store.items.length;
      store.items.push(snapshot);
      store.streamIndex.set(streamKey, nextIndex);
      store.familyIndex.set(familyKey, nextIndex);
      return;
    }
    store.items[index] = { ...store.items[index], ...snapshot };
    store.streamIndex.set(streamKey, index);
    store.familyIndex.set(familyKey, index);
    return;
  }

  if (["text_start", "thinking_start"].includes(kind)) {
    // 同一 Agent 的上一块可能因 task.cancel() 没有及时收到 end。新块必须
    // 使用自己的 block_id，不能复用 family 索引覆盖上一条已有内容。
    const previousFamilyIndex = store.familyIndex.get(familyKey);
    if (previousFamilyIndex !== undefined) {
      const previous = store.items[previousFamilyIndex];
      if (previous && kindOf(previous).endsWith("_stream")) {
        store.items[previousFamilyIndex] = {
          ...previous,
          event_type: `${family}_end`,
          interrupted: true,
        };
        const previousKey = String(previous._streamKey || "");
        if (previousKey) store.streamIndex.delete(previousKey);
      }
      store.familyIndex.delete(familyKey);
    }
    const index = store.items.length;
    store.items.push({ ...event, content: "", _streamKey: streamKey, _family: family });
    store.streamIndex.set(streamKey, index);
    store.familyIndex.set(familyKey, index);
    return;
  }

  if (["text_delta", "thinking_delta", "text_end", "thinking_end"].includes(kind)) {
    // 事件携带 block/reply id 时只能命中同一块；family 回退仅用于旧版无 id
    // 事件。否则恢复快照会覆盖同 Agent 已完成的上一条消息。
    const index =
      store.streamIndex.get(streamKey) ??
      (!explicitStreamKey ? store.familyIndex.get(familyKey) : undefined) ??
      -1;
    const isEnd = kind.endsWith("_end");
    const full = String(data.full_text || "");
    const delta = String(data.delta || "");
    if (index >= 0) {
      const previous = store.items[index];
      const content = isEnd
        ? full || String(previous.content || "")
        : String(previous.content || "") + delta;
      store.items[index] = {
        ...previous,
        ...event,
        event_type: isEnd ? kind : `${family}_stream`,
        content,
        _streamKey: streamKey,
        _family: family,
      };
      if (isEnd) {
        store.streamIndex.delete(streamKey);
        if (store.familyIndex.get(familyKey) === index)
          store.familyIndex.delete(familyKey);
      } else {
        store.streamIndex.set(streamKey, index);
        store.familyIndex.set(familyKey, index);
      }
      return;
    }
    const content = full || delta || eventText(event);
    if (!content) return;
    const nextIndex = store.items.length;
    store.items.push({
      ...event,
      event_type: isEnd ? kind : `${family}_stream`,
      content,
      _streamKey: streamKey,
      _family: family,
    });
    if (!isEnd) {
      store.streamIndex.set(streamKey, nextIndex);
      store.familyIndex.set(familyKey, nextIndex);
    }
    return;
  }

  // 工具结果正文由 ToolResult* 流事件单独推送（tool_call_end 的 output 恒为
  // 空串）。按 tool_call_id 合并进已有的工具条目；若结果先到则新建条目。
  if (kind === "tool_result") {
    const id = String(data.tool_call_id || "");
    if (!id) return;
    const index = store.toolIndex.get(id) ?? -1;
    const previous = index >= 0 ? store.items[index] : undefined;
    const previousData = previous ? dataOf(previous) : {};
    const output = String(data.output || "");
    const merged: Event = {
      ...(previous || {}),
      ...event,
      event_type: "tool_call_end",
      tool_call_id: id,
      tool_name: String(data.tool_name || previousData.tool_name || ""),
      output,
      output_chars: Number(data.output_chars || output.length),
      result_returned: true,
      result_chars: Number(data.output_chars || output.length),
      truncated: Boolean(data.truncated),
      state: String(data.state || ""),
    };
    if (index >= 0) {
      store.items[index] = merged;
      const toolListIndex = store.toolListIndex.get(id);
      if (toolListIndex !== undefined) store.toolItems[toolListIndex] = merged;
      return;
    }
    const nextIndex = store.items.length;
    store.items.push(merged);
    store.toolItems.push(merged);
    store.toolIndex.set(id, nextIndex);
    store.toolListIndex.set(id, store.toolItems.length - 1);
    return;
  }

  if (kind.startsWith("tool_call")) {
    const id = String(data.tool_call_id || data.reply_id || "");
    const index = id ? store.toolIndex.get(id) ?? -1 : -1;
    if (kind === "tool_call_delta" && index < 0) return;
    const previous = index >= 0 ? store.items[index] : undefined;
    const previousData = previous ? dataOf(previous) : {};
    const fullArgs = String(
      data.full_args ||
        (String(previousData.full_args || "") + String(data.delta || "")),
    );
    const output = String(data.output || previousData.output || "");
    const merged: Event = {
      ...(previous || {}),
      ...event,
      event_type: kind === "tool_call_start" ? kind : "tool_call_end",
      tool_call_id: id,
      tool_name: String(data.tool_name || previousData.tool_name || ""),
      full_args: fullArgs,
      // ToolCallEnd 可能先于 tool_result 到达：空 output 不能覆盖已收到的结果。
      output,
      output_chars: Number(data.output_chars || previousData.output_chars || 0),
      result_returned: Boolean(
        data.result_returned || previousData.result_returned || output,
      ),
      result_chars: Number(
        data.result_chars || previousData.result_chars || output.length,
      ),
      truncated: Boolean(data.truncated ?? previousData.truncated),
      state: String(data.state || previousData.state || ""),
    };
    if (index >= 0) {
      store.items[index] = merged;
      const toolListIndex = store.toolListIndex.get(id);
      if (toolListIndex !== undefined) store.toolItems[toolListIndex] = merged;
      return;
    }
    const nextIndex = store.items.length;
    store.items.push(merged);
    store.toolItems.push(merged);
    if (id) {
      store.toolIndex.set(id, nextIndex);
      store.toolListIndex.set(id, store.toolItems.length - 1);
    }
    return;
  }

  const text = eventText(event);
  const previous = store.items.at(-1);
  if (
    text &&
    previous &&
    eventText(previous) === text &&
    agentOf(previous).name === agent
  )
    return;
  store.items.push(event);
}

function normalizeEvents(values: Event[], sessionId = ""): EventStore {
  const store = emptyEventStore(sessionId);
  values.forEach((event) => mergeEventInto(store, event));
  return store;
}

function mergeEventBatch(store: EventStore, values: Event[]): EventStore {
  if (!values.length) return store;
  // Responses API 经常按单个汉字产生 delta。先把同一内容块的相邻
  // 增量压成一段，再进入 mergeEvent，避免一帧内反复复制整个事件数组。
  const compacted: Event[] = [];
  for (const value of values) {
    const event = safeEvent(value);
    const kind = kindOf(event);
    const previous = compacted.at(-1);
    const previousKind = previous ? kindOf(previous) : "";
    if (
      previous &&
      (kind === "text_delta" || kind === "thinking_delta") &&
      previousKind === kind &&
      String(dataOf(previous).block_id || dataOf(previous).reply_id || "") ===
        String(dataOf(event).block_id || dataOf(event).reply_id || "") &&
      String(previous.agent_name || previous.agent || "system") ===
        String(event.agent_name || event.agent || "system")
    ) {
      compacted[compacted.length - 1] = {
        ...previous,
        ...event,
        delta: String(dataOf(previous).delta || "") + String(dataOf(event).delta || ""),
      };
    } else {
      compacted.push(event);
    }
  }
  const next = cloneEventStore(store);
  compacted.forEach((event) => mergeEventInto(next, event));
  return next;
}

function mapEventStore(store: EventStore, mapper: (event: Event) => Event): EventStore {
  return normalizeEvents(store.items.map(mapper), store.sessionId);
}

export function eventsForSession(store: EventStore, sessionId: string): Event[] {
  return store.sessionId === sessionId ? store.items : [];
}

const MarkdownContent = memo(function MarkdownContent({ children }: { children: string }) {
  return (
    <ReactMarkdown
      remarkPlugins={[remarkGfm]}
      components={{
        a: ({ children: label, ...props }) => (
          <a {...props} target="_blank" rel="noreferrer">
            {label}
          </a>
        ),
      }}
    >
      {children}
    </ReactMarkdown>
  );
});

const StreamingMarkdown = memo(function StreamingMarkdown({ children }: { children: string }) {
  const latestText = useRef(children);
  const timerRef = useRef(0);
  const [renderedText, setRenderedText] = useState(children);
  latestText.current = children;
  useEffect(() => {
    if (timerRef.current) return;
    // Markdown 解析比纯文本昂贵：以约 8 FPS 增量排版，流结束时由
    // MarkdownContent 立即接管最终全文，兼顾实时格式与输入响应性。
    timerRef.current = window.setTimeout(() => {
      timerRef.current = 0;
      setRenderedText(latestText.current);
    }, 120);
  }, [children]);
  useEffect(
    () => () => {
      if (timerRef.current) window.clearTimeout(timerRef.current);
    },
    [],
  );
  return <MarkdownContent>{renderedText}</MarkdownContent>;
});

function sameToolEvents(previous: { events: Event[] }, next: { events: Event[] }) {
  let previousIndex = previous.events.length - 1;
  let nextIndex = next.events.length - 1;
  while (true) {
    while (previousIndex >= 0 && !kindOf(previous.events[previousIndex]).startsWith("tool_call"))
      previousIndex -= 1;
    while (nextIndex >= 0 && !kindOf(next.events[nextIndex]).startsWith("tool_call"))
      nextIndex -= 1;
    if (previousIndex < 0 || nextIndex < 0)
      return previousIndex === nextIndex;
    if (previous.events[previousIndex] !== next.events[nextIndex]) return false;
    previousIndex -= 1;
    nextIndex -= 1;
  }
}

const TOOL_ARG_LABELS: Record<string, string> = {
  id: "计划编号",
  content: "计划内容",
  phase: "执行阶段",
  status: "执行状态",
  evidence: "完成证据",
  command: "执行命令",
  focus: "侦察重点",
  objective: "行动目标",
  reason: "执行理由",
  target: "目标地址",
  input_path: "输入文件",
  image_path: "图片路径",
  language: "语言",
  selected_plan_id: "选定方案",
  priority_order: "优先级顺序",
};

const TOOL_ARG_VALUE_LABELS: Record<string, string> = {
  planning: "规划阶段",
  recon: "侦察阶段",
  analysis: "分析阶段",
  exploitation: "攻击验证阶段",
  post_exploitation: "后渗透阶段",
  ir_identification: "研判定位阶段",
  ir_containment: "遏制评估阶段",
  ir_eradication: "根除验证阶段",
  ir_recovery: "恢复确认阶段",
  completed: "已完成",
  in_progress: "进行中",
  pending: "待执行",
  failed: "失败",
  skipped: "已跳过",
};

function parseToolArguments(raw: string): { parsed: boolean; value: unknown } {
  let value: unknown = raw.trim();
  if (!value) return { parsed: false, value: "" };
  for (let depth = 0; depth < 3 && typeof value === "string"; depth += 1) {
    const candidate = value.trim();
    if (!candidate.startsWith("{") && !candidate.startsWith("[") && !candidate.startsWith('"'))
      break;
    try {
      value = JSON.parse(candidate);
    } catch {
      break;
    }
  }
  return { parsed: typeof value !== "string", value };
}

function ToolArgumentValue({ value, field = "" }: { value: unknown; field?: string }) {
  if (Array.isArray(value)) {
    return (
      <div className="tool-arg-array">
        {value.map((item, index) => (
          <div className="tool-arg-array-item" key={index}>
            <span>{index + 1}</span>
            <ToolArgumentValue value={item} />
          </div>
        ))}
      </div>
    );
  }
  if (value && typeof value === "object")
    return <ToolArgumentsObject value={value as Record<string, unknown>} />;
  if (typeof value === "boolean")
    return <span className={`tool-arg-chip ${value ? "positive" : "negative"}`}>{value ? "是" : "否"}</span>;
  if (value === null || value === undefined)
    return <span className="tool-arg-empty">未设置</span>;
  const text = String(value);
  const translated = TOOL_ARG_VALUE_LABELS[text.toLowerCase()];
  if (translated || field === "phase" || field === "status")
    return <span className="tool-arg-chip">{translated || text}</span>;
  return <span className="tool-arg-text">{text}</span>;
}

function ToolArgumentsObject({ value }: { value: Record<string, unknown> }) {
  return (
    <div className="tool-args-structured">
      {Object.entries(value).map(([key, item]) => (
        <div className="tool-arg-row" key={key}>
          <div className="tool-arg-name">
            <b>{TOOL_ARG_LABELS[key] || key.replaceAll("_", " ")}</b>
            {TOOL_ARG_LABELS[key] && <code>{key}</code>}
          </div>
          <div className="tool-arg-value">
            <ToolArgumentValue value={item} field={key} />
          </div>
        </div>
      ))}
    </div>
  );
}

const TOOL_STATE_LABELS: Record<string, string> = {
  success: "成功",
  error: "失败",
  denied: "拒绝",
  interrupted: "中断",
};

/** 结构化工具结果按 JSON 缩进展示；纯文本原样保留换行。
 *  shell 类工具返回 {stdout, stderr, returncode}，直接把 stdout 顶到前面，
 *  元数据（返回码/超时/错误）放到末尾，避免用户在转义 JSON 里找输出。 */
export function formatToolOutput(raw: string): string {
  const text = raw.trim();
  if (!text || (text[0] !== "{" && text[0] !== "[")) return raw;
  try {
    const value: unknown = JSON.parse(text);
    if (value && typeof value === "object" && !Array.isArray(value)) {
      const record = value as Record<string, unknown>;
      const stdout = typeof record.stdout === "string" ? record.stdout : "";
      const stderr = typeof record.stderr === "string" ? record.stderr : "";
      if (stdout.trim() || stderr.trim()) {
        const parts: string[] = [];
        if (stdout.trim()) parts.push(stdout.replace(/\s+$/, ""));
        if (stderr.trim()) parts.push(`[stderr]\n${stderr.replace(/\s+$/, "")}`);
        const extras = Object.fromEntries(
          Object.entries(record).filter(
            ([key]) => key !== "stdout" && key !== "stderr",
          ),
        );
        if (Object.keys(extras).length) {
          parts.push(`[meta] ${JSON.stringify(extras)}`);
        }
        return parts.join("\n\n");
      }
    }
    return JSON.stringify(value, null, 2);
  } catch {
    return raw;
  }
}

const ToolHistoryEntry = memo(function ToolHistoryEntry({
  event,
  isLatest,
}: {
  event: Event;
  isLatest: boolean;
}) {
  const [expanded, setExpanded] = useState(isLatest);
  const data = dataOf(event);
  const info = agentOf(event);
  const toolName = String(data.tool_name || "执行工具");
  const args = String(data.full_args || "");
  const output = String(data.output || "");
  // tool_result 事件（AgentScope ToolResult* 流）携带正文；旧会话只有
  // result_chars 元数据，没有正文。
  const outputChars = Number(data.output_chars || data.result_chars || 0);
  const truncated = Boolean(data.truncated);
  const state = String(data.state || "");
  const stateLabel = TOOL_STATE_LABELS[state] || state;
  const resultReturned = Boolean(data.result_returned);
  const formatArgs = (raw: unknown) => {
    const text = String(raw || "").trim();
    if (!text) return null;
    const result = parseToolArguments(text);
    if (result.parsed && result.value && typeof result.value === "object")
      return <ToolArgumentValue value={result.value} />;
    return <pre className="tool-command">{String(result.value || text)}</pre>;
  };
  return (
    <details
      className={`tool-history-entry ${info.tone}`}
      open={expanded}
      onToggle={(toggleEvent) => setExpanded(toggleEvent.currentTarget.open)}
    >
      <summary>
        <span className={`tool-history-agent ${info.tone}`}>{info.agentKey}</span>
        <b>{TOOL_LABELS[toolName] || toolName}</b>
        <small>{toolName}</small>
      </summary>
      {expanded && (
        <div className="tool-history-detail">
          <label>调用参数</label>
          {formatArgs(args) || <em>未提供参数</em>}
          <label>
            工具结果
            {resultReturned && outputChars > 0 ? (
              <em className="tool-result-meta">
                {outputChars.toLocaleString()} 字符
                {truncated ? " · 已截断" : ""}
                {stateLabel ? ` · ${stateLabel}` : ""}
              </em>
            ) : stateLabel ? (
              <em className="tool-result-meta">{stateLabel}</em>
            ) : null}
          </label>
          {output ? (
            <pre
              className={`tool-history-output${
                state === "error" || state === "denied" ? " error" : ""
              }`}
            >
              {formatToolOutput(output)}
            </pre>
          ) : outputChars > 0 ? (
            <p className="empty-note">
              旧会话未记录内联输出（{outputChars.toLocaleString()} 字符）。
              完整内容见任务产物中的 stdout.txt / stderr.txt。
            </p>
          ) : (
            <p className="empty-note">
              该工具未返回文本结果（可能为二进制/多模态输出）。
            </p>
          )}
        </div>
      )}
    </details>
  );
});

const ToolHistoryPanel = memo(function ToolHistoryPanel({ events }: { events: Event[] }) {
  const calls = events;
  const [visibleTools, setVisibleTools] = useState(60);
  const listRef = useRef<HTMLDivElement>(null);
  const followLatestRef = useRef(true);
  const scrollFrameRef = useRef(0);
  const hiddenTools = Math.max(0, calls.length - visibleTools);
  const visibleCalls = hiddenTools ? calls.slice(-visibleTools) : calls;
  const latestCall = visibleCalls.at(-1);
  const latestData = latestCall ? dataOf(latestCall) : {};
  const latestSignature = latestCall
    ? `${String(latestData.tool_call_id || latestCall.seq || visibleCalls.length)}:${String(latestData.full_args || "").length}:${String(latestData.output || "").length}`
    : "";

  useEffect(() => {
    if (!followLatestRef.current) return;
    cancelAnimationFrame(scrollFrameRef.current);
    scrollFrameRef.current = requestAnimationFrame(() => {
      const list = listRef.current;
      if (list) list.scrollTop = list.scrollHeight;
    });
    return () => cancelAnimationFrame(scrollFrameRef.current);
  }, [latestSignature]);

  return (
    <section className="side-section tool-history-section">
      <div className="side-title">
        <Terminal size={15} />
        工具调用历史 <span>{calls.length}</span>
      </div>
      <div
        className="tool-history-list"
        ref={listRef}
        onScroll={(scrollEvent) => {
          const list = scrollEvent.currentTarget;
          followLatestRef.current =
            list.scrollHeight - list.scrollTop - list.clientHeight < 72;
        }}
      >
        {hiddenTools > 0 && (
          <button
            type="button"
            className="quiet-button full"
            onClick={() => setVisibleTools((count) => Math.min(count + 60, calls.length))}
          >
            加载更早的 {hiddenTools} 条工具记录
          </button>
        )}
        {calls.length ? (
          visibleCalls.map((event, index) => (
            <ToolHistoryEntry
              event={event}
              isLatest={index === visibleCalls.length - 1}
              key={String(dataOf(event).tool_call_id || event.seq || index)}
            />
          ))
        ) : (
          <p className="empty-note">暂无工具调用记录</p>
        )}
      </div>
    </section>
  );
}, sameToolEvents);

function systemNoticeText(event: Event) {
  const kind = kindOf(event);
  const data = dataOf(event);
  if (kind === "approval_required") return "⚠️ 等待人工审批…";
  if (kind === "approval_resolved")
    return data.approved === true
      ? "✅ 审批已通过，进入攻击阶段"
      : String(data.decision || "").includes("补充侦察")
        ? "🔎 审批决定：先补充侦察"
        : "❌ 审批已拒绝";
  if (kind === "phase_change")
    return `阶段切换 → ${phaseLabel(String(data.phase || event.content || ""))}`;
  if (kind === "mission_start") return `🚀 ${eventText(event)}`;
  if (kind === "mission_end") return `🏁 ${eventText(event)}`;
  if (kind === "mission_cancelled") return `⏹ ${eventText(event)}`;
  if (kind === "steering_received") return "📥 已接收新情报，行动指挥正在调整任务";
  if (kind === "report_ready") return "📄 对话总结与 PDF 报告已生成";
  if (kind === "error") return `❌ ${eventText(event)}`;
  if (kind === "flag_found")
    return `🚩 FLAG 已找到：${String(data.flag || eventText(event))}`;
  const text = eventText(event);
  return text.trim().startsWith("{") ? "任务状态已更新" : text;
}
/** Token 数紧凑显示：12,345 → 12.3K；1,234,567 → 1.23M；0 → 0。 */
function formatTokenCount(value: number): string {
  const n = Number(value || 0);
  if (!Number.isFinite(n) || n <= 0) return "0";
  if (n < 1000) return String(n);
  if (n < 1_000_000) return `${(n / 1000).toFixed(n < 10_000 ? 1 : 0)}K`;
  return `${(n / 1_000_000).toFixed(n < 10_000_000 ? 2 : 1)}M`;
}

function phaseLabel(phase?: string) {
  return (
    (
      {
        planning: "规划",
        recon: "侦察",
        analysis: "研判",
        exploitation: "利用验证",
        post_exploitation: "后渗透",
        ir_identification: "研判定位",
        ir_containment: "遏制评估",
        ir_eradication: "根除验证",
        ir_recovery: "恢复确认",
        completed: "已完成",
        failed: "失败",
        cancelled: "已停止",
      } as Record<string, string>
    )[phase || ""] ||
    phase ||
    "--"
  );
}

function approvalStatusMeta(mission: Mission) {
  const status = String(
    mission.exploitation_approval_status ||
    (mission.exploitation_approved ? "approved" : "not_requested"),
  );
  const values: Record<string, { label: string; tone: string }> = {
    not_requested: { label: "未触发", tone: "neutral" },
    pending: { label: "待审批", tone: "pending" },
    approved: { label: "已批准", tone: "approved" },
    denied: { label: "已拒绝", tone: "denied" },
    recon_requested: { label: "补充侦察", tone: "recon" },
    unavailable: { label: "通道不可用", tone: "denied" },
    cancelled: { label: "审批已取消", tone: "neutral" },
    legacy_unknown: { label: "历史状态未知", tone: "neutral" },
  };
  return values[status] || values.legacy_unknown;
}

function Login({ onReady }: { onReady: () => void }) {
  const [user, setUser] = useState(""),
    [password, setPassword] = useState(""),
    [inviteCode, setInviteCode] = useState(""),
    [version, setVersion] = useState({
      version: "unknown", branch: "unknown", commit: "unknown",
    }),
    [register, setRegister] = useState(false);
  useEffect(() => {
    void api.version().then(setVersion).catch(() => undefined);
  }, []);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      if (register) await api.register(user, password, "", inviteCode);
      const r = await api.login(user, password);
      auth.set(r.access_token);
      onReady();
    } catch (err) {
      toast.error(String(err));
    }
  };
  return (
    <main className="login-page">
      <form className="login-card" onSubmit={submit}>
        <div className="login-mark">
          <img className="theme-logo-light" src={lightLogo} alt="灵枢" />
          <img className="theme-logo-dark" src={darkLogo} alt="灵枢" />
          <i />
        </div>
        <h1>
          灵枢 <small>Lingshu</small>
        </h1>
        <p className="kicker">MULTI-AGENT SECURITY CONSOLE</p>
        <div className="login-tabs">
          <button
            type="button"
            className={!register ? "active" : ""}
            onClick={() => setRegister(false)}
          >
            登录
          </button>
          <button
            type="button"
            className={register ? "active" : ""}
            onClick={() => setRegister(true)}
          >
            注册
          </button>
        </div>
        <label>
          用户名
          <input
            value={user}
            onChange={(e) => setUser(e.target.value)}
            required
            placeholder="请输入用户名"
          />
        </label>
        <label>
          密码
          <input
            value={password}
            type="password"
            onChange={(e) => setPassword(e.target.value)}
            required
            placeholder="请输入密码"
          />
        </label>
        {register && (
          <label>
            注册邀请码
            <input value={inviteCode} onChange={(e) => setInviteCode(e.target.value)} required placeholder="由管理员提供" />
          </label>
        )}
        <button className="danger-button">
          {register ? "创建账户" : "进入控制台"} <span>→</span>
        </button>
        <footer><GitBranch size={11} /> 版本 {version.version} · 分支 {version.branch} · 提交 {version.commit}<br/>
          广交院·信智学院 | Lingshu Agent 项目 <br/>
          <a href="https://beian.miit.gov.cn/">粤ICP备2024275751号</a>
          <br/>
          <a href="https://beian.miit.gov.cn/">粤ICP备2025430595号</a>
          </footer>
      </form>
    </main>
  );
}

function useModelProviders() {
  const [providers, setProviders] = useState<ModelProviderOption[]>([]);
  useEffect(() => { void api.modelProviders().then((data) => setProviders(data.providers || [])).catch(() => setProviders([])); }, []);
  return providers;
}

// ── 运行模式（standard=完整渗透工作流 / fast=快速夺旗）：全局默认 + 单任务可改 ──
export type RunMode = "standard" | "fast";

// 防御性读取会话 target_info：历史列表接口可能返回 JSON 字符串形态
function targetInfoOf(
  session: { target_info?: unknown } | null | undefined,
): { run_mode?: string } & Record<string, unknown> {
  const raw = session?.target_info;
  if (typeof raw === "string") {
    try {
      return JSON.parse(raw) as { run_mode?: string } & Record<string, unknown>;
    } catch {
      return {};
    }
  }
  return (raw as Record<string, unknown>) || {};
}

function useRunMode() {
  const [runMode, setRunMode] = useState<RunMode>(() =>
    localStorage.getItem("lingshu_run_mode") === "fast" ? "fast" : "standard");
  const toggleRunMode = useCallback((mode?: RunMode) => {
    setRunMode((old) => {
      const next = mode ?? (old === "fast" ? "standard" : "fast");
      localStorage.setItem("lingshu_run_mode", next);
      return next;
    });
  }, []);
  return { runMode, toggleRunMode };
}

function ModePicker({ value, onChange }: { value: RunMode; onChange: (mode: RunMode) => void }) {
  return (
    <div className="mode-picker" role="radiogroup" aria-label="运行模式">
      <button
        type="button"
        className={value === "standard" ? "selected" : ""}
        onClick={() => onChange("standard")}
      >
        <b>标准模式</b>
        <small>完整渗透工作流：侦察 → 规划 → 审批 → 攻击 → 报告</small>
      </button>
      <button
        type="button"
        className={value === "fast" ? "selected" : ""}
        onClick={() => onChange("fast")}
      >
        <b>快速模式 ⚡</b>
        <small>单指挥官调度专家子 Agent，跳过规划与人工审批，主打夺旗速度</small>
      </button>
    </div>
  );
}

function NewMission({ onCreated, openSignal = 0 }: { onCreated: (id: string) => void; openSignal?: number }) {
  const providers = useModelProviders();
  const { runMode, toggleRunMode } = useRunMode();
  const [open, setOpen] = useState(false),
    [target, setTarget] = useState(""),
    [files, setFiles] = useState<File[]>([]),
    [submitting, setSubmitting] = useState(false),
    [goal, setGoal] = useState(""),
    [provider, setProvider] = useState(""),
    [model, setModel] = useState(""),
    [intensity, setIntensity] = useState("medium"),
    [qwenToolMode, setQwenToolMode] = useState("simple");
  const [fastSummary, setFastSummary] = useState(false);
  const [missionMode, setMissionMode] = useState("auto");
  const [autoScopeExpand, setAutoScopeExpand] = useState(false);
  const [c2Approved, setC2Approved] = useState(false);
  // 处置授权：与 C2 同源，只在创建任务时确认。应急响应默认勾选（用户明确要求
  // "既然是应急响应就默认授权"），其余模式默认关闭；运行中不可补授权。
  const [containmentApproved, setContainmentApproved] = useState(true);
  // root 提权授权：与处置授权分开——后者是「允许动手」，本项是「允许以
  // root 动手」。非 root 登录账号（如 togje）处置 www-data 属主的
  // webshell 时必需，否则 mkdir /var/quarantine、chmod、mv 全部 EACCES。
  // 默认关闭：提权影响面比处置本身更大，必须操作员显式勾选。
  const [rootPrivilegeApproved, setRootPrivilegeApproved] = useState(false);
  // 应急响应远程处置凭据（可选）：仅随任务 JSON 保存，用于含远程受控主机的 contain_apply
  const [sshUser, setSshUser] = useState("");
  const [sshPassword, setSshPassword] = useState("");
  const [sshPort, setSshPort] = useState("22");
  const [sshKeyPath, setSshKeyPath] = useState("");
  const showSshAuth = missionMode === "incident_response" || missionMode === "auto";
  const showContainmentAuth = missionMode === "incident_response" || missionMode === "auto";
  // 单任务模式（默认跟随全局，对话框内可改）
  const [mode, setMode] = useState<RunMode>("standard");
  useEffect(() => { if (open) setMode(runMode); }, [open, runMode]);
  useEffect(() => { if (openSignal > 0) setOpen(true); }, [openSignal]);
  const selectedProvider = providers.find((item) => item.id === provider);
  const submitLock = useRef(false);
  useEffect(() => {
    if (!providers.length) return;
    const current = providers.find((item) => item.id === provider);
    if (!current) {
      setProvider(providers[0].id);
      setModel(providers[0].models?.[0] || "");
      return;
    }
    const models = current.models || [];
    // 模型状态与下拉显示保持一致：未手动选择时跟随该供应商的默认（首个）模型，
    // 避免视觉上已显示模型而实际提交了空值（会话头部会退回"默认模型"）。
    setModel((prev) => (prev && models.includes(prev) ? prev : models[0] || ""));
  }, [providers, provider]);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitLock.current) return;
    if (!target.trim() && files.length === 0) {
      toast.error("请输入授权目标或上传目标文件");
      return;
    }
    if (!provider) {
      toast.error("尚未启用任何模型，请先由超级管理员配置模型 API");
      return;
    }
    submitLock.current = true;
    setSubmitting(true);
    try {
      const uploaded = files.length ? await api.upload(files) : null;
      const enteredTarget = target.trim();
      // 附件与网络授权目标是两个独立概念：上传的文件作为分析对象，
      // 输入框中的 IP/主机名作为本次网络操作的授权范围。
      const resolvedTarget = enteredTarget || uploaded?.target || "";
      // 远程处置凭据：不填 host，由后端锚定任务目标主机（避免 URL/端口的写法差异）
      const sshPortNumber = Number(sshPort.trim());
      const remoteAuth = showSshAuth && sshUser.trim()
        ? {
            user: sshUser.trim(),
            ...(sshPassword ? { password: sshPassword } : {}),
            ...(sshKeyPath.trim() ? { key_path: sshKeyPath.trim() } : {}),
            ...(Number.isInteger(sshPortNumber) && sshPortNumber > 0 && sshPortNumber !== 22
              ? { port: sshPortNumber } : {}),
          }
        : null;
      const r = await api.create({
        target: resolvedTarget,
        ...(enteredTarget && uploaded ? { attachment_target: uploaded.target } : {}),
        goal,
        provider,
        model,
        thinking_intensity: intensity,
        ...(mode === "fast" ? { mode: "fast", fast_summary: fastSummary } : {}),
        ...(missionMode !== "auto" ? { mission_mode: missionMode } : {}),
        ...(autoScopeExpand ? { auto_scope_expand: true } : {}),
        ...(c2Approved ? { c2_approved: true } : {}),
        // 必须显式传值：省略时后端会按 IR 默认授权推断，操作员取消勾选会被忽略
        containment_approved: showContainmentAuth ? containmentApproved : false,
        // root 提权授权：只在处置授权开启时可勾选（没授权处置就谈不上提权）
        root_privilege_approved: showContainmentAuth && containmentApproved
          ? rootPrivilegeApproved : false,
        ...(remoteAuth ? { target_auth: remoteAuth } : {}),
        ...(provider === "qwen" || provider.startsWith("qwen::")
          ? { qwen_tool_call_mode: qwenToolMode } : {}),
      });
      // 顶栏切换开关已移除：把本次选择的模式持久化为新建任务的默认值
      toggleRunMode(mode);
      setOpen(false);
      setFiles([]);
      setTarget("");
      onCreated(r.session_id);
    } catch (err) {
      toast.error(String(err));
    } finally {
      setSubmitting(false);
      submitLock.current = false;
    }
  };
  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Trigger asChild>
        <button className="new-mission">
          <Plus size={15} />
          新建测试任务
        </button>
      </Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay className="overlay" />
        <Dialog.Content className="modal submission-modal two-col-modal">
          <Dialog.Title>创建授权测试任务</Dialog.Title>
          <p>{mode === "fast"
            ? "快速模式：指挥官直接调度专家解题，利用审批已自动预置（CTF 沙箱场景）。"
            : "所有攻击类操作都将在利用前要求人工批准。"}</p>
          <form onSubmit={submit}>
            <fieldset disabled={submitting} className="submission-fields two-col">
            <div className="mission-col">
            <label>
              授权目标（可与附件同时填写）
              <input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder={files.length ? "IP / 主机名（附件的网络授权目标，可选）" : "IP / 主机名 / 文件路径"}
              />
            </label>
            <div className="target-divider"><span>或 / 并且</span></div>
            <label className={`upload-field ${files.length ? "selected" : ""}`}>
              <Upload size={18} />
              <span>
                <b>{files.length ? `已选择 ${files.length} 个文件` : "上传目标文件（可多选）"}</b>
                <small>
                  {files.length
                    ? `${(files.reduce((sum, file) => sum + file.size, 0) / 1024 / 1024).toFixed(2)} MB · ${files.map((file) => file.name).join("、")}`
                    : "支持压缩包、二进制、流量包和图片等；单文件 100MB，总计 300MB"}
                </small>
              </span>
              <input
                type="file"
                multiple
                onChange={(e) => {
                  const selected = Array.from(e.target.files || []);
                  setFiles(selected);
                }}
              />
            </label>
            <label>
              任务目标
              <textarea
                className="mission-goal"
                value={goal}
                onChange={(e) => setGoal(e.target.value)}
                rows={3}
                placeholder="获取 Flag / 对授权目标完成渗透测试评估…（留空按任务模式自动推导）"
              />
            </label>
            </div>
            <div className="mission-col">
            <ModePicker value={mode} onChange={setMode} />
            <label>
              模型提供商
              <select
                value={provider}
                onChange={(e) => { setProvider(e.target.value); setModel(""); }}
                disabled={!providers.length}
              >
                {!providers.length && <option value="">未配置可用模型</option>}
                {providers.map((item) => <option key={item.id} value={item.id}>{item.label} · {item.id}</option>)}
              </select>
              {!providers.length && <small>尚无可用模型：请点击左侧「模型管理」添加你自己的大模型 API</small>}
            </label>
            <div className="select-row">
              <label>
                思考强度
                <select value={intensity} onChange={(e) => setIntensity(e.target.value)}>
                  <option value="off">关闭</option>
                  <option value="low">低</option>
                  <option value="medium">中（默认）</option>
                  <option value="high">高</option>
                </select>
              </label>
              <label>
                模型
                <select value={model} onChange={(e) => setModel(e.target.value)}>
                  {(selectedProvider?.models?.length
                    ? selectedProvider.models.map((name) => <option key={name} value={name}>{name}{selectedProvider.models_detail?.find((m) => m.name === name)?.vision ? " · 多模态" : ""}</option>)
                    : <option value="">默认模型</option>)}
                </select>
              </label>
            </div>
            <label>
              任务模式
              <select value={missionMode} onChange={(e) => setMissionMode(e.target.value)}>
                <option value="auto">自动判定（按目标与任务描述）</option>
                <option value="mlps">等保测评（三级计算环境基线核查）</option>
                <option value="incident_response">应急响应（本地取证/日志/镜像分析）</option>
                <option value="authorized_pentest">授权渗透测试</option>
                <option value="hybrid_taskbook">混合任务书</option>
                <option value="ctf">CTF 夺旗</option>
              </select>
            </label>
            {showSshAuth && (
              <details className="ssh-auth-block">
                <summary>目标 SSH 凭据（可选，用于应急响应远程取证/处置）</summary>
                <div className="ssh-auth-grid">
                  <label>
                    用户名
                    <input
                      value={sshUser}
                      onChange={(e) => setSshUser(e.target.value)}
                      placeholder="如 root / togie"
                      autoComplete="off"
                    />
                  </label>
                  <label>
                    密码
                    <input
                      type="password"
                      value={sshPassword}
                      onChange={(e) => setSshPassword(e.target.value)}
                      placeholder="留空则用私钥或默认密钥"
                      autoComplete="new-password"
                    />
                  </label>
                  <label>
                    端口
                    <input
                      value={sshPort}
                      onChange={(e) => setSshPort(e.target.value)}
                      inputMode="numeric"
                      placeholder="22"
                    />
                  </label>
                  <label>
                    私钥路径
                    <input
                      value={sshKeyPath}
                      onChange={(e) => setSshKeyPath(e.target.value)}
                      placeholder="可选，如 /root/.ssh/id_ed25519"
                    />
                  </label>
                </div>
                <small>
                  仅应急响应任务生效：Agent 经 ssh 在目标主机执行处置动作，主机锚定
                  本任务目标，密码经环境变量传递、不进入命令行。凭据随任务 JSON
                  保存（与任务描述同级的明文），请勿在共享环境填写生产口令。
                </small>
              </details>
            )}
            {(provider === "qwen" || provider.startsWith("qwen::")) && <label>
              工具调用难度
              <select value={qwenToolMode} onChange={(e) => setQwenToolMode(e.target.value)}>
                <option value="simple">简单（兼容 AgentWorld）</option>
                <option value="standard">标准（批量嵌套参数）</option>
              </select>
            </label>}
            {mode === "fast" && <label className="fast-summary-toggle">
              <input
                type="checkbox"
                checked={fastSummary}
                onChange={(e) => setFastSummary(e.target.checked)}
              />
              <span>
                <b>收尾生成总结报告</b>
                <small>默认关闭省 token；需要验证报告生成链路时勾选。</small>
              </span>
            </label>}
            <label className="fast-summary-toggle">
              <input
                type="checkbox"
                checked={autoScopeExpand}
                onChange={(e) => setAutoScopeExpand(e.target.checked)}
              />
              <span>
                <b>测绘发现自动入授权范围</b>
                <small>仅私网新主机且限 mlps/渗透任务；公网地址仍需人工审批。</small>
              </span>
            </label>
            {missionMode !== "incident_response" && missionMode !== "mlps" && (
              <label className="fast-summary-toggle">
                <input
                  type="checkbox"
                  checked={c2Approved}
                  onChange={(e) => setC2Approved(e.target.checked)}
                />
                <span>
                  <b>授权 C2 持久控制</b>
                  <small>
                    标准/快速模式均生效；创建后不可在作战台补授权。需要 msfrpcd 已配置，
                    动作仍受授权范围约束。
                  </small>
                </span>
              </label>
            )}
            {showContainmentAuth && (
              <label className="fast-summary-toggle">
                <input
                  type="checkbox"
                  checked={containmentApproved}
                  onChange={(e) => setContainmentApproved(e.target.checked)}
                />
                <span>
                  <b>授权处置（清除 / 加固 / 封禁）</b>
                  <small>
                    应急响应默认开启。授权后 Agent 可在封闭动作目录内删除恶意文件、
                    打补丁、封禁 IP、重启服务；每条动作登记回滚并自动只读复测。
                    创建后不可补授权。
                  </small>
                </span>
              </label>
            )}
            {showContainmentAuth && containmentApproved && (
              <label className="fast-summary-toggle">
                <input
                  type="checkbox"
                  checked={rootPrivilegeApproved}
                  onChange={(e) => setRootPrivilegeApproved(e.target.checked)}
                />
                <span>
                  <b>授权 root 提权（sudo）</b>
                  <small>
                    非 root 登录账号（如 togje）处置 www-data 属主的 webshell 时必需——
                    否则 mkdir /var/quarantine、chmod、mv 全部报
                    &quot;Operation not permitted&quot;。勾选后处置通道在目标主机上用
                    sudo 执行（密码经 stdin 传入，不出现在 ps 里）。
                    默认关闭：提权影响面比处置本身更大。
                  </small>
                </span>
              </label>
            )}
            </div>
            </fieldset>
            <div className="modal-actions">
              <Dialog.Close className="quiet-button" disabled={submitting}>取消</Dialog.Close>
              <button className="danger-button" disabled={submitting || !providers.length}>
                {submitting ? <><LoaderCircle className="button-spinner" size={15} /> 正在创建会话…</> : "启动任务"}
              </button>
            </div>
          </form>
          {submitting && <div className="submission-loading"><LoaderCircle className="loading-orbit" size={30} /><b>正在创建任务</b><small>请勿重复点击，正在分配独立会话与执行环境…</small></div>}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function RerunMission({
  open,
  source,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  source: (Session & Record<string, unknown>) | null;
  onOpenChange: (open: boolean) => void;
  onCreated: (id: string) => void;
}) {
  const providers = useModelProviders();
  const { runMode, toggleRunMode } = useRunMode();
  const [target, setTarget] = useState(""),
    [goal, setGoal] = useState(""),
    [provider, setProvider] = useState("deepseek"),
    [model, setModel] = useState(""),
    [intensity, setIntensity] = useState("medium"),
    [qwenToolMode, setQwenToolMode] = useState("simple"),
    [fastSummary, setFastSummary] = useState(false),
    [autoScopeExpand, setAutoScopeExpand] = useState(false),
    [c2Approved, setC2Approved] = useState(false),
    [containmentApproved, setContainmentApproved] = useState(true),
    [rootPrivilegeApproved, setRootPrivilegeApproved] = useState(false),
    [missionMode, setMissionMode] = useState("auto"),
    [withContext, setWithContext] = useState(true),
    [sshUser, setSshUser] = useState(""),
    [sshPassword, setSshPassword] = useState(""),
    [sshPort, setSshPort] = useState("22"),
    [sshKeyPath, setSshKeyPath] = useState(""),
    [submitting, setSubmitting] = useState(false),
    [mode, setMode] = useState<RunMode>("standard");
  const showSshAuth = missionMode === "incident_response" || missionMode === "auto";
  const showContainmentAuth = missionMode === "incident_response" || missionMode === "auto";
  const selectedProvider = providers.find((item) => item.id === provider);
  const submitLock = useRef(false);

  useEffect(() => {
    if (!open || !source) return;
    setTarget(String(source.target || ""));
    setGoal(String(source.goal || ""));
    setProvider(String(source.provider || "deepseek"));
    setModel(String(source.model || ""));
    setWithContext(true);
    // 任务模式沿用来源会话（否则应急响应会被重新自动判定，可能判成 web）
    const rawMission = (
      source.mission_state && typeof source.mission_state === "object"
        ? source.mission_state
        : source
    ) as Record<string, unknown>;
    setMissionMode(String(rawMission.mission_mode || "auto"));
    // 远程处置凭据跟随来源会话，重跑时可修改/清空
    const priorAuth = (
      rawMission.target_auth && typeof rawMission.target_auth === "object"
        ? rawMission.target_auth
        : {}
    ) as Record<string, unknown>;
    setSshUser(String(priorAuth.user || ""));
    setSshPassword(String(priorAuth.password || ""));
    setSshPort(priorAuth.port ? String(priorAuth.port) : "22");
    setSshKeyPath(String(priorAuth.key_path || ""));
    // C2 授权跟随来源会话（创建时快照）；重跑时可再确认。
    setC2Approved(targetInfoOf(source).c2_approved === true);
    // 处置授权同样跟随来源会话；来源是应急响应时默认勾选（与新建一致）
    setContainmentApproved(
      rawMission.containment_approved === true
        || String(rawMission.mission_mode || "") === "incident_response",
    );
    // root 提权授权跟随来源会话（默认关闭，只有显式授权过才勾选）
    setRootPrivilegeApproved(rawMission.root_privilege_approved === true);
    // 默认沿用全局模式；来源会话自身是快速模式时跟随它
    setMode(
      targetInfoOf(source).run_mode === "fast"
        ? "fast"
        : runMode,
    );
  }, [open, source, runMode]);

  useEffect(() => {
    if (!open || !providers.length) return;
    const current = providers.find((item) => item.id === provider);
    if (!current) {
      const defaultProvider = providers[0].id;
      setProvider(defaultProvider);
      setModel(providers[0].models?.[0] || "");
      return;
    }
    const models = current.models || [];
    // 与 NewMission 相同的同步语义：旧会话携带的历史值（如 Max/Min 或空）
    // 不在当前供应商模型列表中时，回落到该供应商的默认模型。
    setModel((prev) => (prev && models.includes(prev) ? prev : models[0] || ""));
  }, [open, providers, provider]);

  if (!source) return null;
  const mission =
    source.mission_state && typeof source.mission_state === "object"
      ? (source.mission_state as Mission)
      : (source as Mission);
  const priorPhase = String(mission.phase || source.phase || "未知");
  const priorSuccess =
    mission.success === true || source.success === true
      ? "成功"
      : mission.success === false || source.success === false
        ? "失败"
        : "未完成或已中断";
  const findingsCount = Array.isArray(mission.findings)
    ? mission.findings.length
    : 0;
  const attackCount = Array.isArray(mission.attack_chain)
    ? mission.attack_chain.length
    : 0;

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (submitLock.current) return;
    if (!target.trim()) return;
    if (!providers.some((item) => item.id === provider)) {
      toast.error("尚未启用任何模型，请先由超级管理员配置模型 API");
      return;
    }
    submitLock.current = true;
    setSubmitting(true);
    try {
      const sshPortNumber = Number(sshPort.trim());
      const remoteAuth = showSshAuth && sshUser.trim()
        ? {
            user: sshUser.trim(),
            ...(sshPassword ? { password: sshPassword } : {}),
            ...(sshKeyPath.trim() ? { key_path: sshKeyPath.trim() } : {}),
            ...(Number.isInteger(sshPortNumber) && sshPortNumber > 0 && sshPortNumber !== 22
              ? { port: sshPortNumber } : {}),
          }
        : null;
      const result = await api.create({
        target: target.trim(),
        goal: goal.trim(),
        provider,
        model,
        thinking_intensity: intensity,
        ...(mode === "fast" ? { mode: "fast", fast_summary: fastSummary } : {}),
        ...(missionMode !== "auto" ? { mission_mode: missionMode } : {}),
        ...(autoScopeExpand ? { auto_scope_expand: true } : {}),
        ...(c2Approved ? { c2_approved: true } : {}),
        // 必须显式传值：省略时后端会按 IR 默认授权推断，操作员取消勾选会被忽略
        containment_approved: showContainmentAuth ? containmentApproved : false,
        // root 提权授权：只在处置授权开启时可勾选（没授权处置就谈不上提权）
        root_privilege_approved: showContainmentAuth && containmentApproved
          ? rootPrivilegeApproved : false,
        ...(remoteAuth ? { target_auth: remoteAuth } : {}),
        ...(provider === "qwen" || provider.startsWith("qwen::")
          ? { qwen_tool_call_mode: qwenToolMode } : {}),
        ...(withContext ? { source_session_id: source.id } : {}),
      });
      // 顶栏切换开关已移除：把本次选择的模式持久化为新建任务的默认值
      toggleRunMode(mode);
      onOpenChange(false);
      onCreated(result.session_id);
    } catch (err) {
      toast.error(`再次攻击失败：${String(err)}`);
    } finally {
      setSubmitting(false);
      submitLock.current = false;
    }
  };

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="overlay" />
        <Dialog.Content className="modal rerun-modal submission-modal">
          <Dialog.Title>
            <RotateCcw size={18} /> 再次执行任务
          </Dialog.Title>
          <Dialog.Description>
            可修改靶机目标和模型配置，再基于当前会话创建一项新任务。
          </Dialog.Description>
          <div className="rerun-summary">
            <header>
              <b>前次任务结果</b>
              <span className={priorSuccess === "成功" ? "success" : ""}>
                {priorSuccess}
              </span>
            </header>
            <p>
              阶段：{phaseLabel(priorPhase)} · 侦察发现 {findingsCount} 条 · 攻击步骤 {attackCount} 条
            </p>
            {mission.flag && <code>{String(mission.flag)}</code>}
            {Boolean(mission.summary) && (
              <small>{String(mission.summary).slice(0, 300)}</small>
            )}
          </div>
          <form onSubmit={submit}>
            <fieldset disabled={submitting} className="submission-fields two-col">
            <div className="mission-col">
            <label>
              授权目标
              <input
                value={target}
                onChange={(event) => setTarget(event.target.value)}
                required
                placeholder="IP / 主机名 / 文件路径"
              />
            </label>
            <label>
              任务目标
              <input
                value={goal}
                onChange={(event) => setGoal(event.target.value)}
                placeholder="留空时按任务模式自动推导"
              />
            </label>
            </div>
            <div className="mission-col">
            <ModePicker value={mode} onChange={setMode} />
            <label>
              模型提供商
              <select
                value={provider}
                onChange={(event) => { setProvider(event.target.value); setModel(""); }}
                disabled={!providers.length}
              >
                {!providers.length && <option value="">未配置可用模型</option>}
                {providers.map((item) => <option key={item.id} value={item.id}>{item.label} · {item.id}</option>)}
              </select>
              {!providers.length && <small>尚无可用模型：请点击左侧「模型管理」添加你自己的大模型 API</small>}
            </label>
            <div className="select-row">
              <label>
                思考强度
                <select value={intensity} onChange={(event) => setIntensity(event.target.value)}>
                  <option value="off">关闭</option>
                  <option value="low">低</option>
                  <option value="medium">中（默认）</option>
                  <option value="high">高</option>
                </select>
              </label>
              <label>
                模型
                <select value={model} onChange={(event) => setModel(event.target.value)}>
                  {(selectedProvider?.models?.length
                    ? selectedProvider.models.map((name) => <option key={name} value={name}>{name}</option>)
                    : <option value="">默认模型</option>)}
                </select>
              </label>
            </div>
            <label>
              任务模式
              <select value={missionMode} onChange={(event) => setMissionMode(event.target.value)}>
                <option value="auto">自动判定</option>
                <option value="mlps">等保测评</option>
                <option value="incident_response">应急响应</option>
                <option value="authorized_pentest">授权渗透测试</option>
                <option value="hybrid_taskbook">混合任务书</option>
                <option value="ctf">CTF 夺旗</option>
              </select>
            </label>
            {showSshAuth && (
              <details className="ssh-auth-block" open={Boolean(sshUser)}>
                <summary>目标 SSH 凭据（可选，用于应急响应远程取证/处置）</summary>
                <div className="ssh-auth-grid">
                  <label>
                    用户名
                    <input
                      value={sshUser}
                      onChange={(event) => setSshUser(event.target.value)}
                      placeholder="如 root / togie"
                      autoComplete="off"
                    />
                  </label>
                  <label>
                    密码
                    <input
                      type="password"
                      value={sshPassword}
                      onChange={(event) => setSshPassword(event.target.value)}
                      placeholder="留空则用私钥或默认密钥"
                      autoComplete="new-password"
                    />
                  </label>
                  <label>
                    端口
                    <input
                      value={sshPort}
                      onChange={(event) => setSshPort(event.target.value)}
                      inputMode="numeric"
                      placeholder="22"
                    />
                  </label>
                  <label>
                    私钥路径
                    <input
                      value={sshKeyPath}
                      onChange={(event) => setSshKeyPath(event.target.value)}
                      placeholder="可选，如 /root/.ssh/id_ed25519"
                    />
                  </label>
                </div>
                <small>
                  仅在应急响应任务中生效；主机锚定本任务目标，密码经环境变量传递。
                  凭据随任务 JSON 保存（明文）。
                </small>
              </details>
            )}
            {(provider === "qwen" || provider.startsWith("qwen::")) && <label>
              工具调用难度
              <select value={qwenToolMode} onChange={(event) => setQwenToolMode(event.target.value)}>
                <option value="simple">简单（兼容 AgentWorld）</option>
                <option value="standard">标准（批量嵌套参数）</option>
              </select>
            </label>}
            {mode === "fast" && <label className="fast-summary-toggle">
              <input
                type="checkbox"
                checked={fastSummary}
                onChange={(event) => setFastSummary(event.target.checked)}
              />
              <span>
                <b>收尾生成总结报告</b>
                <small>默认关闭省 token；需要验证报告生成链路时勾选。</small>
              </span>
            </label>}
            <label className="fast-summary-toggle">
              <input
                type="checkbox"
                checked={autoScopeExpand}
                onChange={(event) => setAutoScopeExpand(event.target.checked)}
              />
              <span>
                <b>测绘发现自动入授权范围</b>
                <small>仅私网新主机且限 mlps/渗透任务。</small>
              </span>
            </label>
            {missionMode !== "incident_response" && missionMode !== "mlps" && (
              <label className="fast-summary-toggle">
                <input
                  type="checkbox"
                  checked={c2Approved}
                  onChange={(event) => setC2Approved(event.target.checked)}
                />
                <span>
                  <b>授权 C2 持久控制</b>
                  <small>
                    标准/快速模式均生效；创建后不可在作战台补授权。需要 msfrpcd 已配置，
                    动作仍受授权范围约束。
                  </small>
                </span>
              </label>
            )}
            {showContainmentAuth && (
              <label className="fast-summary-toggle">
                <input
                  type="checkbox"
                  checked={containmentApproved}
                  onChange={(event) => setContainmentApproved(event.target.checked)}
                />
                <span>
                  <b>授权处置（清除 / 加固 / 封禁）</b>
                  <small>
                    应急响应默认开启。授权后 Agent 可在封闭动作目录内删除恶意文件、
                    打补丁、封禁 IP、重启服务；每条动作登记回滚并自动只读复测。
                  </small>
                </span>
              </label>
            )}
            {showContainmentAuth && containmentApproved && (
              <label className="fast-summary-toggle">
                <input
                  type="checkbox"
                  checked={rootPrivilegeApproved}
                  onChange={(event) => setRootPrivilegeApproved(event.target.checked)}
                />
                <span>
                  <b>授权 root 提权（sudo）</b>
                  <small>
                    非 root 登录账号处置 www-data 属主的 webshell 时必需——
                    否则 mkdir /var/quarantine、chmod、mv 全部报
                    &quot;Operation not permitted&quot;。勾选后处置通道在目标主机上用
                    sudo 执行（密码经 stdin 传入，不出现在 ps 里）。
                  </small>
                </span>
              </label>
            )}
            <label className="rerun-context">
              <input
                type="checkbox"
                checked={withContext}
                onChange={(event) => setWithContext(event.target.checked)}
              />
              <span>
                <b>携带前次任务上下文</b>
                <small>复用已发现的服务、漏洞证据和攻击路径，避免重复侦察。</small>
              </span>
            </label>
            </div>
            </fieldset>
            <div className="modal-actions">
              <Dialog.Close className="quiet-button" disabled={submitting}>
                取消
              </Dialog.Close>
              <button className="danger-button" disabled={submitting || !providers.length}>
                <RotateCcw size={14} />
                {submitting ? <><LoaderCircle className="button-spinner" size={15} /> 正在创建…</> : "开始再次攻击"}
              </button>
            </div>
          </form>
          {submitting && <div className="submission-loading"><LoaderCircle className="loading-orbit" size={30} /><b>正在创建新任务</b><small>正在复用配置并建立新会话，请稍候…</small></div>}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function MissionContextDialog({
  open,
  onOpenChange,
  target,
  goal,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  target: string;
  goal: string;
}) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="overlay" />
        <Dialog.Content className="modal mission-context-modal">
          <header className="mission-context-header">
            <div>
              <Dialog.Title>完整任务信息</Dialog.Title>
              <Dialog.Description>当前会话保存的授权目标与任务要求</Dialog.Description>
            </div>
            <Dialog.Close className="icon-button" aria-label="关闭完整任务信息">
              <X size={17} />
            </Dialog.Close>
          </header>
          <section className="mission-context-block">
            <span>授权目标</span>
            <pre>{target}</pre>
          </section>
          <section className="mission-context-block">
            <span>任务要求</span>
            <pre>{goal}</pre>
          </section>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function ApprovalDialog({
  request,
  onDecision,
}: {
  request: Record<string, unknown> | null;
  onDecision: (
    decision: "批准" | "补充侦察" | "拒绝",
    selection: {
      selected_plan_id: string;
      priority_order: string[];
      target_auth?: {
        user: string; password?: string; port?: number; key_path?: string;
      };
    },
  ) => Promise<void>;
}) {
  const [submitting, setSubmitting] = useState(false);
  const summary =
    request?.scan_summary && typeof request.scan_summary === "object"
      ? (request.scan_summary as Record<string, unknown>)
      : {};
  const approvalType = String(summary.approval_type || request?.approval_type || "exploitation");
  const isScopeApproval = approvalType === "scope";
  const isContainmentApproval = approvalType === "containment";
  const containmentPlan =
    summary.containment_plan && typeof summary.containment_plan === "object"
      ? (summary.containment_plan as Record<string, unknown>)
      : {};
  const needsRemoteAuth =
    isContainmentApproval && summary.requires_remote_auth === true;
  const [sshUser, setSshUser] = useState("");
  const [sshPassword, setSshPassword] = useState("");
  const [sshPort, setSshPort] = useState("22");
  const [sshKeyPath, setSshKeyPath] = useState("");
  const scopeRequest = summary.scope_request && typeof summary.scope_request === "object"
    ? (summary.scope_request as Record<string, unknown>) : {};
  const options = (Array.isArray(summary.approval_options)
    ? summary.approval_options
    : [])
    .filter((value): value is Record<string, unknown> => Boolean(value) && typeof value === "object")
    .map((value): AttackOption => ({
      id: String(value.id || ""),
      title: String(value.title || "攻击验证方案"),
      risk: String(value.risk || "未知"),
      summary: String(value.summary || ""),
      steps: Array.isArray(value.steps) ? value.steps.map(String) : [],
    }))
    .filter((value) => value.id);
  const [selectedId, setSelectedId] = useState("");
  const [priority, setPriority] = useState<string[]>([]);
  useEffect(() => {
    const ids = options.map((option) => option.id);
    setSelectedId(ids[0] || "");
    setPriority(ids);
    setSshUser("");
    setSshPassword("");
    setSshPort("22");
    setSshKeyPath("");
  }, [request]);
  if (!request) return null;
  const findings = Array.isArray(summary.findings) ? summary.findings : [];
  const plans = Array.isArray(summary.plan_items)
    ? summary.plan_items
      : Array.isArray(request?.plan_items)
      ? request.plan_items
      : [];
  const movePriority = (id: string, offset: -1 | 1) => {
    setPriority((current) => {
      const index = current.indexOf(id), nextIndex = index + offset;
      if (index < 0 || nextIndex < 0 || nextIndex >= current.length) return current;
      const next = [...current];
      [next[index], next[nextIndex]] = [next[nextIndex], next[index]];
      return next;
    });
  };
  const orderedOptions = priority
    .map((id) => options.find((option) => option.id === id))
    .filter((option): option is AttackOption => Boolean(option));
  const decide = async (decision: "批准" | "补充侦察" | "拒绝") => {
    if (submitting) return;
    const port = Number(sshPort.trim());
    const targetAuth = needsRemoteAuth && sshUser.trim()
      ? {
          user: sshUser.trim(),
          ...(sshPassword ? { password: sshPassword } : {}),
          ...(sshKeyPath.trim() ? { key_path: sshKeyPath.trim() } : {}),
          ...(Number.isInteger(port) && port > 0 && port !== 22 ? { port } : {}),
        }
      : undefined;
    if (decision === "批准" && needsRemoteAuth && !targetAuth) {
      toast.error("该处置需在目标主机执行：请填写 SSH 用户名与密码/私钥后再批准");
      return;
    }
    setSubmitting(true);
    try {
      await onDecision(decision, {
        selected_plan_id: selectedId,
        priority_order: priority,
        ...(targetAuth ? { target_auth: targetAuth } : {}),
      });
    } finally {
      setSubmitting(false);
    }
  };
  return (
    <Dialog.Root open>
      <Dialog.Portal>
        <Dialog.Overlay className="overlay approval-overlay" />
        <Dialog.Content
          className="approval-modal"
          onEscapeKeyDown={(event) => event.preventDefault()}
          onPointerDownOutside={(event) => event.preventDefault()}
        >
          <header>
            <span><ShieldAlert size={21} /></span>
            <div>
              <Dialog.Title>
                {isContainmentApproval
                  ? "处置授权人工审批"
                  : isScopeApproval ? "授权范围人工审批" : "攻击阶段人工审批"}
              </Dialog.Title>
              <Dialog.Description>
                {isContainmentApproval
                  ? "Orchestrator 请求在目标主机/本机执行处置动作（清除、加固、隔离）"
                  : isScopeApproval
                    ? "Orchestrator 请求将新目标纳入有效授权范围"
                    : "Orchestrator 请求进入 EXPLOITATION 阶段"}
              </Dialog.Description>
            </div>
          </header>
          <div className="approval-content">
            <section className="approval-meta">
              <span>授权目标</span>
              <b>{String(summary.target || request.target || "当前任务目标")}</b>
            </section>
            {isScopeApproval && (
              <section className="approval-meta">
                <span>待纳入目标</span>
                <b>{String(scopeRequest.target || "未指定")}</b>
                <small>{String(scopeRequest.reason || request.reason || "")}</small>
              </section>
            )}
            <section>
              <h3>申请理由</h3>
              <div className="approval-reason">
                <MarkdownContent>
                  {String(request.reason || "Orchestrator 请求执行验证或利用操作。")}
                </MarkdownContent>
              </div>
            </section>
            {isContainmentApproval && (
              <section>
                <h3>处置方案</h3>
                <div className="approval-plan">
                  <div>
                    <CircleDot size={13} />
                    <span>
                      动作：<code>{String(containmentPlan.kind || "—")}</code>
                      {" → "}
                      <code>{String(containmentPlan.target || "—")}</code>
                    </span>
                  </div>
                  {Boolean(containmentPlan.command) && (
                    <div><CircleDot size={13} /><span>命令：<code>{String(containmentPlan.command)}</code></span></div>
                  )}
                  <div>
                    <CircleDot size={13} />
                    <span>
                      执行位置：{containmentPlan.remote ? "目标主机（SSH）" : "本机"}
                      {" · "}可逆：{containmentPlan.reversible ? "是" : "否"}
                    </span>
                  </div>
                  <div>
                    <CircleDot size={13} />
                    <span>
                      回滚：{containmentPlan.rollback
                        ? <code>{String(containmentPlan.rollback)}</code>
                        : "不可逆"}
                    </span>
                  </div>
                  <div>
                    <CircleDot size={13} />
                    <span>
                      复测：{containmentPlan.verify_command
                        ? <code>{String(containmentPlan.verify_command)}</code>
                        : "未定义（执行后不自动复测）"}
                    </span>
                  </div>
                </div>
                <p className="approval-help">
                  批准后本任务后续处置动作不再逐条询问（仍受封闭动作目录、范围校验与审计链约束）；
                  执行后自动只读复测，复测不通过会在任务记录中标记。
                </p>
              </section>
            )}
            {needsRemoteAuth && (
              <section>
                <h3>目标 SSH 凭据（必填）</h3>
                <p className="approval-help">
                  处置必须在目标主机执行：填写凭据后随本次批准提交（不写入会话消息），
                  仅保存在任务状态中；主机固定为任务目标，不可修改。
                </p>
                <div className="approval-auth-grid">
                  <label>
                    用户名
                    <input
                      value={sshUser}
                      onChange={(event) => setSshUser(event.target.value)}
                      placeholder="如 root / togie"
                      autoComplete="off"
                    />
                  </label>
                  <label>
                    密码
                    <input
                      type="password"
                      value={sshPassword}
                      onChange={(event) => setSshPassword(event.target.value)}
                      placeholder="留空则用私钥"
                      autoComplete="new-password"
                    />
                  </label>
                  <label>
                    端口
                    <input
                      value={sshPort}
                      onChange={(event) => setSshPort(event.target.value)}
                      inputMode="numeric"
                      placeholder="22"
                    />
                  </label>
                  <label>
                    私钥路径
                    <input
                      value={sshKeyPath}
                      onChange={(event) => setSshKeyPath(event.target.value)}
                      placeholder="可选，如 /root/.ssh/id_ed25519"
                    />
                  </label>
                </div>
              </section>
            )}
            {!isScopeApproval && findings.length > 0 && (
              <section>
                <h3>侦察依据</h3>
                <div className="approval-items">
                  {findings.slice(-5).map((finding, index) => {
                    const value =
                      finding && typeof finding === "object"
                        ? (finding as Record<string, unknown>)
                        : { report: String(finding) };
                    return (
                      <article key={index}>
                        <b>{String(value.source || `发现 ${index + 1}`)}</b>
                        <div className="approval-finding-markdown">
                          <MarkdownContent>
                            {String(value.report || value.content || "暂无可展示的侦察内容。")}
                          </MarkdownContent>
                        </div>
                      </article>
                    );
                  })}
                </div>
              </section>
            )}
            {!isScopeApproval && !isContainmentApproval && orderedOptions.length > 0 && (
              <section>
                <h3>选择攻击方案并调整优先级</h3>
                <p className="approval-help">单击方案完成选择；使用箭头调整候选方案执行优先级。</p>
                <div className="approval-options">
                  {orderedOptions.map((option, index) => (
                    <article
                      key={option.id}
                      className={selectedId === option.id ? "selected" : ""}
                      onClick={() => setSelectedId(option.id)}
                    >
                      <input
                        type="radio"
                        name="attack-option"
                        checked={selectedId === option.id}
                        onChange={() => setSelectedId(option.id)}
                      />
                      <div>
                        <header>
                          <b>{index + 1}. {option.title}</b>
                          <span className={`risk risk-${option.risk}`}>风险 {option.risk}</span>
                        </header>
                        <p>{option.summary}</p>
                        {option.steps.length > 0 && (
                          <ol>{option.steps.map((step, stepIndex) => <li key={stepIndex}>{step}</li>)}</ol>
                        )}
                      </div>
                      <aside>
                        <button
                          type="button"
                          title="提高优先级"
                          disabled={index === 0}
                          onClick={(event) => { event.stopPropagation(); movePriority(option.id, -1); }}
                        ><ArrowUp size={14} /></button>
                        <button
                          type="button"
                          title="降低优先级"
                          disabled={index === orderedOptions.length - 1}
                          onClick={(event) => { event.stopPropagation(); movePriority(option.id, 1); }}
                        ><ArrowDown size={14} /></button>
                      </aside>
                    </article>
                  ))}
                </div>
              </section>
            )}
            {!isScopeApproval && !isContainmentApproval && plans.length > 0 && (
              <section>
                <h3>拟执行计划</h3>
                <div className="approval-plan">
                  {plans.map((plan, index) => {
                    const value =
                      plan && typeof plan === "object"
                        ? (plan as Record<string, unknown>)
                        : { content: String(plan) };
                    return (
                      <div key={String(value.id || index)}>
                        <CircleDot size={13} />
                        <span>{String(value.content || "待执行步骤")}</span>
                      </div>
                    );
                  })}
                </div>
              </section>
            )}
          </div>
          <footer>
            <button
              className="approval-reject"
              disabled={submitting}
              onClick={() => void decide("拒绝")}
            >
              拒绝
            </button>
            {!isScopeApproval && !isContainmentApproval && <button
              className="approval-recon"
              disabled={submitting}
              onClick={() => void decide("补充侦察")}
            >
              补充侦察
            </button>}
            <button
              className="approval-approve"
              disabled={submitting || (orderedOptions.length > 0 && !selectedId)}
              onClick={() => void decide("批准")}
            >
              <CheckCircle2 size={16} /> {isContainmentApproval
                ? "授权并执行"
                : isScopeApproval ? "批准范围" : "批准攻击"}
            </button>
          </footer>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

// 与 Docker 版对齐：AgentCard 只依赖 event 本身，memo 判等在流式期间
// 几乎恒成立，避免 referenceIndex 引用变化击穿整列表 memo。
const AgentCard = memo(function AgentCard({ event: value }: { event: Event }) {
  const event = safeEvent(value),
    info = agentOf(event),
    Icon = info.icon,
    rawText = eventText(event),
    kind = kindOf(event),
    data = dataOf(event),
    displayName = info.name.includes(" - ") ? info.name : info.expert;
  // 元数据事件不渲染（历史会话回放/旧缓存里可能仍有存量）
  if (NON_CONVERSATION_EVENTS.has(kind)) return null;
  const isUserMessage = kind === "user_message" || info.agentKey === "user";
  const isStreaming = kind === "text_stream" || kind === "thinking_stream";
  const text = rawText;
  if (kind === "expert_joined") {
    const expertName = String(
      data.expert_name || data.agent || "安全专家",
    );
    const expertInfo = agentOf({ agent_name: expertName });
    const ExpertIcon = expertInfo.icon;
    return (
      <div className="expert-join-row">
        <div className={`expert-join-card ${expertInfo.tone}`}>
          <span className="expert-icon">
            <ExpertIcon size={18} />
          </span>
          <span className="expert-join-label">专家加入</span>
          <span className="expert-join-name">{expertName}</span>
          <span className="expert-join-state">已加入当前任务</span>
        </div>
      </div>
    );
  }
  if (
    (
      !isUserMessage &&
      String(event.agent_name || event.agent || "system").toLowerCase() === "system" &&
      !kind.includes("tool_call")
    ) ||
    [
      "approval_required",
      "approval_resolved",
      "phase_change",
      "mission_start",
      "mission_end",
      "mission_cancelled",
      "steering_received",
      "error",
      "flag_found",
    ].includes(kind)
  )
    return (
      <div className={kind === "phase_change" ? "phase-divider" : "system-notice"}>
        <span>{systemNoticeText(event) || "任务状态已更新"}</span>
      </div>
    );
  if (kind.includes("thinking"))
    return (
      <details className={`agent-card thinking ${info.tone}`}>
        <summary>
          <span className="agent-avatar">
            <Icon size={15} />
          </span>
          <b>{displayName}</b>
          <i>{info.agentKey} · 推理过程</i>
          <ChevronDown size={15} />
        </summary>
        <div className="thinking-body">
          {isStreaming ? (
            <StreamingMarkdown>{text || "正在推理…"}</StreamingMarkdown>
          ) : (
            <MarkdownContent>{text || "正在推理…"}</MarkdownContent>
          )}
        </div>
      </details>
    );
  if (kind.includes("tool_call")) {
    const toolName = String(data.tool_name || "执行工具");
    return (
      <div className="system-notice tool-notice">
        <span>
          🔧 [{displayName}] 调用工具：{TOOL_LABELS[toolName] || toolName}
        </span>
      </div>
    );
  }
  return (
    <article
      className={`agent-card ${info.tone} ${info.tone === "user" ? "operator" : ""}`}
    >
      <header>
        <span className="agent-avatar">
          <Icon size={15} />
        </span>
        <div>
          <b>{displayName}</b>
          <small>
            {info.agentKey} · {info.role}
            {isUserMessage && event.delivery_state === "queued" ? " · 排队发送" : ""}
            {isUserMessage && event.delivery_state === "sent" ? " · 已发送" : ""}
            {isUserMessage && event.delivery_state === "failed" ? " · 发送失败" : ""}
          </small>
        </div>
        <i>{kind.replaceAll("_", " ")}</i>
      </header>
      <div className="agent-body">
        {isStreaming ? (
          <StreamingMarkdown>{text || "正在输出…"}</StreamingMarkdown>
        ) : (
          <MarkdownContent>
            {text || (kind === "text_start" ? "正在输出…" : "任务状态已更新")}
          </MarkdownContent>
        )}
      </div>
    </article>
  );
});

function PlanPanel({ mission, phase }: { mission: Mission; phase?: string }) {
  const items = mission.plan_items || [];
  return (
    <section className="side-section plan-section">
      <div className="side-title">
        <ClipboardList size={15} />
        作战计划 <span>{items.length}</span>
      </div>
      <div className="plan-list">
        {items.length ? (
          items.map((item) => (
          <article
            className={`plan-line ${item.status} ${item.phase === phase ? "active" : ""}`}
            key={item.id}
          >
            <span>
              {item.status === "completed" ? (
                <CheckCircle2 size={14} />
              ) : (
                <CircleDot size={14} />
              )}
            </span>
            <div>
              <b>{item.content}</b>
              <small>
                {phaseLabel(item.phase)} ·{" "}
                {item.expert || item.origin || "待分配"}
              </small>
              {item.evidence && <em>{item.evidence}</em>}
            </div>
          </article>
          ))
        ) : (
          <p className="empty-note">Brain 制定计划后将在此处显示。</p>
        )}
      </div>
    </section>
  );
}

function formatArtifactSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function EvidenceBadge({ status }: { status?: string }) {
  const label =
    status === "verified" ? "已验证" : status === "failed" ? "验证失败" : "未验证";
  return <span className={`evidence-badge ${status || "unverified"}`}>{label}</span>;
}

function EvidencePanel({
  mission,
  onDownload,
}: {
  mission: Mission;
  onDownload: (path: string) => void;
}) {
  const records = mission.evidence_records || [];
  const [visible, setVisible] = useState(30);
  useEffect(() => {
    setVisible(30);
  }, [records.length]);
  const shown = records.slice(-visible);
  return (
    <section className="side-section evidence-section">
      <div className="side-title">
        <FileSearch size={15} />
        证据记录 <span>{records.length}</span>
      </div>
      <div className="evidence-list">
        {shown.length ? (
          shown.map((item) => (
            <details className="evidence-line" key={item.id}>
              <summary>
                <span className="evidence-id">{item.id}</span>
                <b title={item.source}>{item.source || "未知来源"}</b>
                <EvidenceBadge status={item.verification?.status} />
              </summary>
              <div className="evidence-detail">
                <p className="evidence-summary">{item.summary}</p>
                <small>
                  类型 {item.kind || "—"} · 置信度{" "}
                  {Math.round((item.confidence || 0) * 100)}%
                  {item.created_at ? ` · ${item.created_at}` : ""}
                </small>
                {item.verification?.replay_command && (
                  <pre className="evidence-verify">
                    {item.verification.replay_command}
                  </pre>
                )}
                {item.verification?.detail && (
                  <small>验证结论：{item.verification.detail}</small>
                )}
                {item.artifact && (
                  <button
                    type="button"
                    className="artifact-chip"
                    onClick={() => item.artifact && onDownload(item.artifact)}
                    title={`下载 ${item.artifact}`}
                  >
                    <FileDown size={12} />
                    {item.artifact.split("/").pop() || item.artifact}
                  </button>
                )}
              </div>
            </details>
          ))
        ) : (
          <p className="empty-note">暂无证据记录；侦察与攻击报告登记后在此显示。</p>
        )}
      </div>
      {records.length > shown.length && (
        <button
          type="button"
          className="quiet-button full"
          onClick={() => setVisible((v) => v + 60)}
        >
          加载更早的 {records.length - shown.length} 条证据
        </button>
      )}
    </section>
  );
}

function ArtifactPanel({
  sessionId,
  onDownload,
}: {
  sessionId: string;
  onDownload: (path: string) => void;
}) {
  const [items, setItems] = useState<
    { path: string; size: number; modified_at: string }[]
  >([]);
  const [loading, setLoading] = useState(false);
  const load = useCallback(async (id: string) => {
    if (!id) return;
    setLoading(true);
    try {
      const result = await api.artifacts(id);
      setItems(result.artifacts || []);
    } catch {
      setItems([]);
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => {
    setItems([]);
    void load(sessionId);
  }, [sessionId, load]);
  const shown = items.slice(-80).reverse();
  return (
    <section className="side-section artifact-section">
      <div className="side-title">
        <PackageOpen size={15} />
        任务产物 <span>{items.length}</span>
        <button
          type="button"
          className="side-refresh"
          onClick={() => void load(sessionId)}
          title="刷新产物列表"
          aria-label="刷新产物列表"
        >
          <RefreshCw size={12} className={loading ? "spin" : ""} />
        </button>
      </div>
      <div className="artifact-list">
        {shown.length ? (
          shown.map((item) => (
            <button
              type="button"
              className="artifact-row"
              key={item.path}
              onClick={() => onDownload(item.path)}
              title={`下载 ${item.path}`}
            >
              <b>{item.path.split("/").pop()}</b>
              <small>{item.path}</small>
              <em>{formatArtifactSize(item.size)}</em>
            </button>
          ))
        ) : (
          <p className="empty-note">暂无产物文件；工具输出与截图落盘后在此显示。</p>
        )}
      </div>
      {items.length > shown.length && (
        <small className="artifact-more">
          仅显示最近 {shown.length} 个，共 {items.length} 个文件
        </small>
      )}
    </section>
  );
}

const TOOL_STATUS_LABELS: Record<string, string> = {
  available: "可用",
  missing: "缺失",
  degraded: "降级",
  disabled: "已禁用",
};
const PYTHON_PACKAGE_STATUS_LABELS: Record<string, string> = {
  matched: "符合 requirements",
  untracked: "环境额外",
  missing: "requirements 缺失",
  version_mismatch: "版本不匹配",
};
const SYSTEM_TOOL_CATEGORIES = new Set(["runtime", "python_runtime", "mcp"]);

export function ToolingView() {
  const [tools, setTools] = useState<ToolStatus[]>([]),
    [pythonEnvironment, setPythonEnvironment] = useState<PythonEnvironmentStatus | null>(null),
    [tab, setTab] = useState<"ctf" | "system">("ctf"),
    [packageSearch, setPackageSearch] = useState(""),
    [loading, setLoading] = useState(false),
    [error, setError] = useState("");
  const load = async (refresh = false) => {
    setLoading(true);
    setError("");
    try {
      const result = await api.toolingCatalog(refresh);
      setTools(Array.isArray(result.tools) ? result.tools : []);
      setPythonEnvironment(result.environment?.python || null);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  };
  useEffect(() => {
    void load();
  }, []);
  const ctfTools = useMemo(
    () => tools.filter((tool) => !SYSTEM_TOOL_CATEGORIES.has(tool.category || "other")),
    [tools],
  );
  const systemTools = useMemo(
    () => tools.filter((tool) => SYSTEM_TOOL_CATEGORIES.has(tool.category || "other")),
    [tools],
  );
  const visibleTools = tab === "ctf" ? ctfTools : systemTools;
  const tabCounts = useMemo(() => visibleTools.reduce<Record<string, number>>((acc, tool) => {
    const state = tool.status || "missing";
    acc[state] = (acc[state] || 0) + 1;
    return acc;
  }, {}), [visibleTools]);
  const grouped = useMemo(() => {
    const groups = new Map<string, ToolStatus[]>();
    visibleTools.forEach((tool) => {
      const category = tool.category || "other";
      groups.set(category, [...(groups.get(category) || []), tool]);
    });
    return [...groups.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [visibleTools]);
  const visiblePackages = useMemo(() => {
    const keyword = packageSearch.trim().toLowerCase();
    const packages = pythonEnvironment?.packages || [];
    return keyword
      ? packages.filter((item) => `${item.name} ${item.version} ${item.required || ""}`.toLowerCase().includes(keyword))
      : packages;
  }, [packageSearch, pythonEnvironment]);
  const availCount = tools.filter((tool) => (tool.status || "missing") === "available").length;
  const missingCount = tools.filter((tool) => (tool.status || "missing") === "missing").length;
  const systemCount = systemTools.length + (pythonEnvironment?.package_count || 0);
  return (
    <>
      <header className="page-head">
        <div>
          <h1>系统工具状态</h1>
          <small>SYSTEM TOOLING / 攻防工具目录与运行环境健康</small>
        </div>
        <div className="page-head-extra">
          <button className="quiet-button" onClick={() => void load(true)} disabled={loading}>
            <RefreshCw size={13} className={loading ? "spin" : ""} />
            {loading ? "探测中…" : "重新探测工具"}
          </button>
        </div>
      </header>
      <div className="dash-stats">
        <article className="dash-stat"><Wrench size={16} /><b>{ctfTools.length}</b><span>CTF 工具</span></article>
        <article className="dash-stat"><PackageOpen size={16} /><b>{systemCount}</b><span>系统组件</span></article>
        <article className="dash-stat"><CheckCircle2 size={16} /><b>{availCount}</b><span>可用</span></article>
        <article className="dash-stat"><ShieldAlert size={16} /><b className={missingCount ? "stat-bad" : ""}>{missingCount}</b><span>缺失</span></article>
      </div>
      <nav className="asset-tabs">
        <button className={tab === "ctf" ? "active" : ""} onClick={() => setTab("ctf")}>
          CTF 工具 · {ctfTools.length}
        </button>
        <button className={tab === "system" ? "active" : ""} onClick={() => setTab("system")}>
          系统环境 · {systemCount}
        </button>
      </nav>
      {error && <p className="error-note">工具状态读取失败：{error}</p>}
      {tab === "system" && pythonEnvironment && (
        <section className="dash-card dash-wide">
          <header>AgentScope Python 扩展库
            <span className="dash-note">{pythonEnvironment.interpreter} · requirements {pythonEnvironment.requirements_count}</span>
            <span className="card-actions tooling-chips">
              <span className="ok">匹配 {pythonEnvironment.counts.matched || 0}</span>
              <span className="warn">额外 {pythonEnvironment.counts.untracked || 0}</span>
              <span className="bad">缺失 {(pythonEnvironment.counts.missing || 0) + (pythonEnvironment.counts.version_mismatch || 0)}</span>
            </span>
          </header>
          <div className="db-toolbar">
            <label className="python-package-search">
              <Search size={13} />
              <input value={packageSearch} onChange={(event) => setPackageSearch(event.target.value)} placeholder="搜索扩展库、版本或 requirements…" />
            </label>
          </div>
          <div className="dash-scroll">
            <table className="dash-table plain">
              <thead><tr><th>扩展库</th><th>已装版本</th><th>requirements</th><th>状态</th></tr></thead>
              <tbody>
                {visiblePackages.map((item) => (
                  <tr key={`${item.name}-${item.version || item.required}`}>
                    <td><b className="mono-name">{item.name}</b></td>
                    <td><code>{item.version || "未安装"}</code></td>
                    <td>{item.required || "—"}</td>
                    <td><em className={`state-chip ${item.status}`}>{PYTHON_PACKAGE_STATUS_LABELS[item.status] || item.status}</em></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!visiblePackages.length && <p className="empty-note">没有匹配的 Python 扩展库。</p>}
          </div>
        </section>
      )}
      {grouped.map(([category, items]) => (
        <section className="dash-card dash-wide" key={category}>
          <header>{category.toUpperCase()}
            <span className="dash-note">{SYSTEM_TOOL_CATEGORIES.has(category) ? "运行时与 MCP 组件" : "攻防能力工具"}</span>
            <span className="card-actions db-count">{items.length} 项</span>
          </header>
          <table className="dash-table plain">
            <thead><tr><th>工具</th><th>状态</th><th>命令 / 版本</th><th>说明</th></tr></thead>
            <tbody>
              {items.map((tool) => {
                const state = tool.status || "missing";
                return (
                  <tr key={tool.id}>
                    <td>
                      <div className="cell-main">
                        <b>{tool.id}</b>
                        {tool.kind?.startsWith("mcp_") && <small>MCP · {tool.kind.replace("mcp_", "")}</small>}
                      </div>
                    </td>
                    <td><em className={`state-chip ${state}`}>{TOOL_STATUS_LABELS[state] || state}</em></td>
                    <td><code>{tool.command || "未登记命令"}{tool.version ? ` · ${tool.version}` : ""}</code></td>
                    <td className="tool-desc">{tool.error || tool.description || "无附加说明"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </section>
      ))}
      {!loading && tab === "ctf" && !ctfTools.length && <p className="empty-note">暂无 CTF 工具目录数据，点击「重新探测工具」刷新。</p>}
      {!loading && tab === "system" && !systemTools.length && !pythonEnvironment && <p className="empty-note">暂无系统环境数据。</p>}
    </>
  );
}

export function KnowledgeView() {
  const [status, setStatus] = useState<Record<string, unknown>>({}),
    [query, setQuery] = useState(""),
    [results, setResults] = useState<
      { score: number; source: string; snippet: string }[]
    >([]),
    [searching, setSearching] = useState(false),
    [syncing, setSyncing] = useState(false);
  const load = () =>
    api
      .knowledgeStatus()
      .then(setStatus)
      .catch((err) => setStatus({ error: String(err) }));
  useEffect(() => {
    void load();
  }, []);
  const online = status.available === true;
  const docs = Number(status.documents ?? 0);
  const search = async () => {
    if (!query.trim() || searching) return;
    setSearching(true);
    try {
      setResults((await api.knowledgeSearch(query)).results);
    } catch (err) {
      toast.error(String(err));
    } finally {
      setSearching(false);
    }
  };
  const sync = async () => {
    setSyncing(true);
    try {
      setStatus(await api.reindex());
      toast.success("知识库索引已同步");
    } catch (err) {
      toast.error(String(err));
    } finally {
      setSyncing(false);
    }
  };
  return (
    <>
      <header className="page-head">
        <div>
          <h1>本地知识库</h1>
          <small>LOCAL KNOWLEDGE BASE / .RAG 离线语料检索与索引</small>
        </div>
        <div className="page-head-extra">
          <button className="quiet-button" onClick={() => void sync()} disabled={syncing}>
            {syncing ? "同步中…" : "同步 .RAG 文档"}
          </button>
        </div>
      </header>
      <div className="dash-stats">
        <article className="dash-stat"><CircleDot size={16} /><b className={online ? "stat-ok" : "stat-bad"}>{online ? "在线" : "离线"}</b><span>索引状态</span></article>
        <article className="dash-stat"><Database size={16} /><b>{docs}</b><span>文档总数</span></article>
        <article className="dash-stat"><Search size={16} /><b>{results.length}</b><span>本次检索命中</span></article>
        <article className="dash-stat"><ShieldAlert size={16} /><b className={status.error ? "stat-bad" : ""}>{status.error ? 1 : 0}</b><span>错误</span></article>
      </div>
      {Boolean(status.error) && <p className="error-note">{String(status.error)}</p>}
      <section className="dash-card dash-wide">
        <header>语义检索
          <span className="dash-note">检索 .RAG 中的 Writeup 与技术线索</span>
          <span className="card-actions db-count">{results.length} 条结果</span>
        </header>
        <div className="db-toolbar">
          <div className="knowledge-search">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") void search(); }}
              placeholder="检索 Writeup 或技术线索…"
            />
            <button className="quiet-button" disabled={!query.trim() || searching} onClick={() => void search()}>
              <Search size={14} />
              {searching ? "检索中…" : "检索"}
            </button>
          </div>
        </div>
        {results.length ? (
          <table className="dash-table plain">
            <thead><tr><th>来源</th><th>得分</th><th>片段</th></tr></thead>
            <tbody>
              {results.map((r, i) => (
                <tr key={i}>
                  <td className="hit-source">{r.source}</td>
                  <td><code>{r.score.toFixed(3)}</code></td>
                  <td className="hit-snippet">{r.snippet}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p className="empty-note">输入关键词后回车或点击检索；结果按语义相关度排序。</p>
        )}
      </section>
    </>
  );
}

function SuperAdminLogin({ onReady }: { onReady: () => void }) {
  const [username, setUsername] = useState(""), [password, setPassword] = useState(""), [busy, setBusy] = useState(false);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    try {
      const result = await api.login(username, password);
      auth.set(result.access_token);
      const user = await api.me();
      if (user.role !== "superadmin") throw new Error("该账户没有超级管理员权限");
      onReady();
    } catch (error) {
      auth.clear();
      toast.error(String(error));
    } finally { setBusy(false); }
  };
  return <main className="login-page superadmin-login"><form className="login-card" onSubmit={submit}>
    <div className="login-mark"><img className="theme-logo-light" src={lightLogo} alt="灵枢" /><img className="theme-logo-dark" src={darkLogo} alt="灵枢" /><i /></div>
    <h1>系统管理 <small>SUPERADMIN</small></h1><p className="kicker">RESTRICTED SYSTEM ADMINISTRATION</p>
    <label>超级管理员账号<input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required /></label>
    <label>专用密码<input value={password} type="password" onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required /></label>
    <button className="danger-button" disabled={busy}>{busy ? "验证中…" : "进入管理中心"} <span>→</span></button>
    <footer>仅限已授权的系统超级管理员</footer>
  </form></main>;
}

type SuperAdminTab = "users" | "llm" | "embedding" | "usage";
type ModelDraft = ModelApiConfigInput & { clear_api_key?: boolean };

function blankModelDraft(category: "llm" | "embedding"): ModelDraft {
  return category === "llm" ? {
    name: "", category, provider: "deepseek", api_style: "responses", base_url: "https://api.deepseek.com", gateway_mode: "base_url", native_tools: [],
    api_key: "", model_low: "", model_min: "", model_max: "",
    model_name: "deepseek-v4-flash", vision_model: "deepseek-v4-flash-vision-exp",
    dimensions: 0, pass_dimensions: true, enabled: true,
    settings: { temperature: 0.7, top_p: 0.95, max_tokens: 0, max_retries: 3, context_size: 200000, timeout_seconds: 600, thinking_enabled: true },
  } : {
    name: "", category, provider: "openai-compatible", api_style: "embeddings", base_url: "",
    gateway_mode: "base_url", native_tools: [],
    api_key: "", model_low: "", model_min: "", model_max: "", model_name: "",
    dimensions: 1536, pass_dimensions: true, enabled: true,
    settings: { temperature: 0.7, top_p: 0.95, max_tokens: 0, max_retries: 3, context_size: 8191, timeout_seconds: 600, thinking_enabled: false },
  };
}

function modelDraftFromConfig(item: ModelApiConfig): ModelDraft {
  return {
    name: item.name, category: item.category, provider: item.provider,
    api_style: item.api_style, base_url: item.base_url, api_key: "",
    gateway_mode: item.gateway_mode || "base_url",
    native_tools: item.native_tools || [],
    model_low: item.model_low, model_min: item.model_min, model_max: item.model_max,
    model_name: item.model_name, vision_model: item.vision_model || "", dimensions: item.dimensions,
    pass_dimensions: item.pass_dimensions, enabled: item.enabled,
    settings: { ...blankModelDraft(item.category).settings, ...(item.settings || {}) },
  };
}

function ModelConfigDialog({ editing, category, onClose, onSaved }: {
  editing: ModelApiConfig | null; category: "llm" | "embedding"; onClose: () => void; onSaved: () => void;
}) {
  const [draft, setDraft] = useState<ModelDraft>(() => editing ? modelDraftFromConfig(editing) : blankModelDraft(category));
  const [saving, setSaving] = useState(false);
  const change = (key: keyof ModelDraft, value: string | string[] | number | boolean) => setDraft((old) => ({ ...old, [key]: value }));
  const changeSetting = (key: keyof ModelDraft["settings"], value: number | boolean) => setDraft((old) => ({ ...old, settings: { ...old.settings, [key]: value } }));
  const submit = async (event: FormEvent) => {
    event.preventDefault(); setSaving(true);
    try {
      if (editing) await api.updateModelConfig(editing.id, draft);
      else await api.createModelConfig(draft);
      toast.success(editing ? "模型 API 配置已更新" : "模型 API 配置已创建");
      onSaved(); onClose();
    } catch (error) { toast.error(String(error)); }
    finally { setSaving(false); }
  };
  const embedding = category === "embedding";
  const modelClass = embedding ? "OpenAIEmbeddingModel" : draft.api_style === "responses" ? "ResponsesModel · 网关端点/原生工具" : "ChatModel · 网关端点/原生工具";
  const credentialClass = "OpenAICredential";
  return <Dialog.Root open onOpenChange={(open) => !open && onClose()}><Dialog.Portal><Dialog.Overlay className="overlay model-config-overlay" />
    <Dialog.Content className="modal model-config-modal"><Dialog.Title>{editing ? "修改" : "添加"}{embedding ? "嵌入模型" : "大模型"} API</Dialog.Title>
      <Dialog.Description>遵循 AgentScope Chat Model / Embedding Model 构造标准；密钥加密保存，编辑时留空不会替换。 <a href="https://docs.agentscope.io/versions/2.0.7dev/en/building-blocks/model/llm" target="_blank" rel="noreferrer">查看官方参数说明 ↗</a></Dialog.Description>
      <form onSubmit={submit} className="model-config-form">
        <section className="model-runtime-card"><span>AGENTSCOPE RUNTIME</span><b>{modelClass}</b><small>{credentialClass} · stream={embedding ? "N/A" : "True"}</small></section>
        <fieldset className="model-form-section"><legend><i>01</i> 基本信息与 Provider</legend><div className="model-form-grid"><label>配置名称<small>仅用于管理后台识别</small><input value={draft.name} onChange={(e) => change("name", e.target.value)} required /></label>
          <label>Provider 标识<small>可自行输入；小写字母开头，仅允许字母、数字、_、-</small><input list={`provider-presets-${category}`} pattern="[a-z][a-z0-9_-]{1,31}" value={draft.provider} onChange={(e) => { const provider = e.target.value.toLowerCase().replace(/[^a-z0-9_-]/g, ""); setDraft((old) => { const api_style = !embedding && provider === "qwen" ? "chat_completions" : !embedding && provider === "zhipu" ? "responses" : old.api_style; return { ...old, provider, api_style, settings: { ...old.settings, temperature: provider === "qwen" ? 0.3 : 0.7, context_size: provider === "qwen" ? 128000 : api_style === "responses" ? 200000 : 65536 } }; }); }} required /><datalist id={`provider-presets-${category}`}>{embedding && <option value="openai-compatible" />}<option value="deepseek" /><option value="qwen" /><option value="zhipu" /><option value="openai" /><option value="ollama" /><option value="vllm" /><option value="moonshot" /></datalist></label></div>
          <label>API 协议<small>内置 Zhipu 固定使用 Responses；其它自定义 Provider 可自由选择</small><select value={draft.api_style} onChange={(e) => { const api_style = e.target.value as ModelDraft["api_style"]; setDraft((old) => ({ ...old, api_style, settings: { ...old.settings, context_size: api_style === "responses" ? 200000 : 65536 } })); }} disabled={embedding || draft.provider === "qwen" || draft.provider === "zhipu"}>{embedding ? <option value="embeddings">Embeddings API</option> : draft.provider === "qwen" ? <option value="chat_completions">Chat Completions</option> : draft.provider === "zhipu" ? <option value="responses">Responses API</option> : <><option value="responses">Responses API</option><option value="chat_completions">Chat Completions</option></>}</select></label>
        </fieldset>
        <fieldset className="model-form-section"><legend><i>02</i> Credential</legend><label>Base URL<small>复制平台生成的完整网关 URL；不要手动追加 /v1、/responses 或 /chat/completions</small><input value={draft.base_url} onChange={(e) => change("base_url", e.target.value)} placeholder="https://example.com/llm-gateway/proxy/e/…" required /></label>
          {!embedding && <label>网关端点模式<small>完整代理 URL 会原样转发；仅平台把资源端点注册为网关时选择完整端点</small><select value={draft.gateway_mode} onChange={(e) => change("gateway_mode", e.target.value)}><option value="base_url">标准 Base URL（请求 API 资源路径）</option><option value="full_endpoint">完整资源端点网关（请求网关根路径）</option></select></label>}
          {!embedding && <label className="inline-toggle"><input type="checkbox" checked={draft.native_tools.includes("web_search")} onChange={(e) => change("native_tools", e.target.checked ? ["web_search"] : [])} /><span><b>启用模型原生联网搜索</b><small>智谱使用 web_search 工具；Responses 兼容端点使用 provider 原生工具格式</small></span></label>}
          {editing?.api_key_status === "invalid" && <p className="field-help key-invalid-hint">⚠ 该配置的加密密钥已丢失或被轮换，运行时已被停用。请重新填写下方 API Key 并保存即可修复。</p>}
          <label>API Key<small>{editing?.has_api_key ? `当前 ${editing.api_key_masked}；留空则保持不变` : "将使用 Fernet 加密后保存"}</small><input type="password" value={draft.api_key || ""} onChange={(e) => change("api_key", e.target.value)} placeholder={editing?.has_api_key ? "留空保持现有密钥" : "sk-…"} autoComplete="new-password" disabled={!!draft.clear_api_key} required={editing?.api_key_status === "invalid"} /></label>
          {editing?.has_api_key && <label className="inline-danger"><input type="checkbox" checked={!!draft.clear_api_key} onChange={(e) => change("clear_api_key", e.target.checked)} /> 删除已保存 API Key</label>}
        </fieldset>
        <fieldset className="model-form-section"><legend><i>03</i> Model</legend>{!embedding ? <><p className="field-help">指定该提供商的默认模型名；前端创建任务时可从中选择具体模型并单独指定思考强度（off/low/medium/high）。Qwen 单模型端点以 model_name 作为服务端模型标识。</p><div className="model-form-grid"><label>模型名称<input list={`model-presets-${category}`} value={draft.model_name} onChange={(e) => change("model_name", e.target.value)} required /></label></div><div className="model-form-grid three"><label>备用模型 1<small>前端可选</small><input value={draft.model_min} onChange={(e) => change("model_min", e.target.value)} placeholder="可选" /></label><label>备用模型 2<small>前端可选</small><input value={draft.model_max} onChange={(e) => change("model_max", e.target.value)} placeholder="可选" /></label><label>视觉模型<small>允许图片输入时回退</small><input value={draft.vision_model || ""} onChange={(e) => change("vision_model", e.target.value)} placeholder="可选" /></label></div></>
          : <div className="model-form-grid"><label>Embedding 模型<small>知识库检索实际调用的模型名</small><input value={draft.model_name} onChange={(e) => change("model_name", e.target.value)} required /></label><label>输出向量维度<small>必须与模型真实输出一致</small><input type="number" min={1} max={65536} value={draft.dimensions} onChange={(e) => change("dimensions", Number(e.target.value))} required /></label></div>}</fieldset>
        <fieldset className="model-form-section"><legend><i>04</i> Parameters</legend>{!embedding && <><div className="model-form-grid three"><label>Temperature<small>0 稳定 · 2 发散</small><input type="number" min={0} max={2} step={0.05} value={draft.settings.temperature} onChange={(e) => changeSetting("temperature", Number(e.target.value))} /></label><label>Top P<small>核采样范围</small><input type="number" min={0.01} max={1} step={0.01} value={draft.settings.top_p} onChange={(e) => changeSetting("top_p", Number(e.target.value))} /></label><label>Max Tokens<small>0 使用服务端默认值</small><input type="number" min={0} max={1048576} value={draft.settings.max_tokens} onChange={(e) => changeSetting("max_tokens", Number(e.target.value))} /></label></div><label className="inline-toggle"><input type="checkbox" checked={draft.settings.thinking_enabled} onChange={(e) => changeSetting("thinking_enabled", e.target.checked)} /><span><b>启用推理能力</b><small>off 关闭推理；文本模式开启；带 tools 的调用强制关闭</small></span></label></>}
          <details className="model-advanced"><summary>高级运行参数</summary><div className="model-form-grid three"><label>Max Retries<input type="number" min={0} max={10} value={draft.settings.max_retries} onChange={(e) => changeSetting("max_retries", Number(e.target.value))} /></label><label>Context Size<input type="number" min={1024} max={10485760} value={draft.settings.context_size} onChange={(e) => changeSetting("context_size", Number(e.target.value))} /></label><label>Timeout / 秒<input type="number" min={1} max={3600} value={draft.settings.timeout_seconds} onChange={(e) => changeSetting("timeout_seconds", Number(e.target.value))} disabled={embedding} /></label></div></details>
        </fieldset>
        <section className="model-policy"><b>灵枢运行策略</b><span>Streaming {embedding ? "—" : "ON"}</span><span>TOOLS STATE-GUARDED</span><span>Formatter PROVIDER DEFAULT</span><small>为保证实时消息、状态机顺序和 DeepSeek reasoning_item_id 一致性，这些参数由系统锁定。</small></section>
        <div className="model-switches"><label><input type="checkbox" checked={draft.enabled} onChange={(e) => change("enabled", e.target.checked)} /> 启用此配置</label>{embedding && <label><input type="checkbox" checked={draft.pass_dimensions} onChange={(e) => change("pass_dimensions", e.target.checked)} /> 向 API 传递 dimensions</label>}</div>
        <div className="modal-actions"><button type="button" className="quiet-button" onClick={onClose}>取消</button><button className="danger-button" disabled={saving}>{saving ? "保存中…" : "保存配置"}</button></div>
      </form>
    </Dialog.Content></Dialog.Portal></Dialog.Root>;
}

function SuperAdminPage() {
  const [ready, setReady] = useState(!!auth.get()), [tab, setTab] = useState<SuperAdminTab>("users"),
    [users, setUsers] = useState<SystemUser[]>([]),
    [providers, setProviders] = useState<ManagedProvider[]>([]),
    [catalog, setCatalog] = useState<ProviderCatalogEntry[]>([]),
    [configs, setConfigs] = useState<ModelApiConfig[]>([]),
    [loading, setLoading] = useState(false), [target, setTarget] = useState<SystemUser | null>(null),
    [editor, setEditor] = useState<
      | { kind: "provider"; provider: ManagedProvider | null }
      | { kind: "embedding"; config: ModelApiConfig | null }
      | null
    >(null),
    [newPassword, setNewPassword] = useState(""), [search, setSearch] = useState(""),
    [platformUsage, setPlatformUsage] = useState<PlatformUsageSummary | null>(null),
    [usageDays, setUsageDays] = useState(30);
  const loadData = async () => {
    setLoading(true);
    try {
      const [userData, llmData, embData] = await Promise.all([
        api.superadminUsers(), api.llmProviders(), api.modelConfigs("embedding"),
      ]);
      setUsers(userData.users || []);
      setProviders(llmData.providers || []);
      setConfigs(embData.configs || []);
      if (!catalog.length) {
        void api.providerCatalog().then((data) => setCatalog(data.providers || [])).catch(() => setCatalog([]));
      }
    } catch (error) { auth.clear(); setReady(false); toast.error(String(error)); }
    finally { setLoading(false); }
  };
  useEffect(() => { if (!ready) return; void api.me().then((me) => { if (me.role !== "superadmin") throw new Error("需要超级管理员权限"); }).then(loadData).catch((error) => { auth.clear(); setReady(false); toast.error(String(error)); }); }, [ready]);
  // Token 用量 Tab 激活或时间窗变化时按需拉取
  useEffect(() => {
    if (!ready || tab !== "usage") return;
    api.superadminTokenUsage(usageDays)
      .then(setPlatformUsage)
      .catch((error) => toast.error(String(error)));
  }, [ready, tab, usageDays]);
  const resetPassword = async (event: FormEvent) => { event.preventDefault(); if (!target) return; try { await api.resetUserPassword(target.id, newPassword); toast.success(`已重置 ${target.username} 的密码，并使其旧登录失效`); setTarget(null); setNewPassword(""); void loadData(); } catch (error) { toast.error(String(error)); } };
  const removeUser = async (user: SystemUser) => { if (!window.confirm(`确定删除用户“${user.username}”？该操作不可恢复。`)) return; try { await api.deleteUser(user.id); toast.success("用户已删除"); void loadData(); } catch (error) { toast.error(String(error)); } };
  const removeProvider = async (provider: ManagedProvider) => {
    if (!window.confirm(`确定删除供应商配置“${provider.name}”？其 ${provider.models.length} 个模型与加密密钥都会一并删除。`)) return;
    try { await api.deleteLLMProvider(provider.id); toast.success("供应商配置已删除"); void loadData(); }
    catch (error) { toast.error(String(error)); }
  };
  const removeConfig = async (config: ModelApiConfig) => { if (!window.confirm(`确定删除模型配置“${config.name}”？其加密密钥也会一并删除。`)) return; try { await api.deleteModelConfig(config.id); toast.success("模型 API 配置已删除"); void loadData(); } catch (error) { toast.error(String(error)); } };
  const filteredUsers = users.filter((user) => `${user.id} ${user.username} ${user.email || ""} ${user.role}`.toLowerCase().includes(search.toLowerCase()));
  const visibleProviders = providers.filter((item) => `${item.name} ${item.provider} ${item.base_url} ${item.models.map((m) => m.name).join(" ")}`.toLowerCase().includes(search.toLowerCase()));
  const visibleEmbeddings = configs.filter((item) => `${item.name} ${item.provider} ${item.base_url}`.toLowerCase().includes(search.toLowerCase()));
  if (!ready) return <><LiquidGlassLayer /><SuperAdminLogin onReady={() => setReady(true)} /></>;
  const titles = tab === "users" ? ["系统用户管理", "USER ACCESS CONTROL / 账户、密码与访问权限"] : tab === "llm" ? ["大模型供应商管理", "LLM PROVIDER REGISTRY / 供应商、模型列表、超参数与内置工具"] : tab === "usage" ? ["平台 Token 用量", "PLATFORM TOKEN USAGE / 全部用户的模型推理消耗"] : ["嵌入模型 API 管理", "EMBEDDING REGISTRY / 向量模型与知识库连接"];
  return <main className="superadmin-page"><LiquidGlassLayer />
    <aside className="superadmin-sidebar"><div className="superadmin-logo"><span>LS</span><b>LINGSHU<br /><small>CONTROL</small></b></div><p>ADMIN PANEL</p><button className={tab === "users" ? "active" : ""} onClick={() => { setTab("users"); setSearch(""); }}><Database size={17} /><span>用户数据库</span></button><button className={tab === "llm" ? "active" : ""} onClick={() => { setTab("llm"); setSearch(""); }}><BrainCircuit size={17} /><span>大模型 API</span></button><button className={tab === "embedding" ? "active" : ""} onClick={() => { setTab("embedding"); setSearch(""); }}><Network size={17} /><span>嵌入模型 API</span></button><button className={tab === "usage" ? "active" : ""} onClick={() => { setTab("usage"); setSearch(""); }}><Coins size={17} /><span>Token 用量</span></button><button onClick={() => void loadData()}><RotateCcw size={17} /><span>{loading ? "同步中" : "同步数据"}</span></button><div className="superadmin-sidebar-bottom"><button onClick={() => { auth.clear(); setReady(false); }}><LogOut size={17} /><span>安全退出</span></button></div></aside>
    <section className="superadmin-content"><header className="superadmin-header"><div><p className="kicker">LINGSHU · RESTRICTED AREA</p><h1>{titles[0]}</h1><small>{titles[1]}</small></div><span className="superadmin-live"><i /> SYSTEM ONLINE</span></header>
      {tab === "users" ? <><section className="superadmin-stats"><article><span>USERS_TOTAL</span><b>{users.length}</b><i /></article><article><span>SUPERADMIN</span><b>{users.filter((user) => user.role === "superadmin").length}</b><i /></article><article><span>LOGGED_IN</span><b>{users.filter((user) => user.last_login).length}</b><i /></article><article className="danger"><span>FILTERED_VIEW</span><b>{filteredUsers.length}</b><i /></article></section>
        <section className="superadmin-database"><header><div><h2>USER_DATABASE</h2><em>共 {users.length} 条账户记录</em></div><div className="superadmin-toolbar"><label><Search size={14} /><input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="搜索 UID / 用户名 / 邮箱…" /></label><button type="button" className="quiet-button" onClick={() => void loadData()} disabled={loading}>{loading ? "刷新中…" : "刷新"}</button></div></header><div className="superadmin-table-wrap"><table className="superadmin-table"><thead><tr><th>UID</th><th>用户 / USER</th><th>联系方式</th><th>角色权限</th><th>创建时间</th><th>最近登录</th><th>操作</th></tr></thead><tbody>{filteredUsers.map((user) => <tr key={user.id}><td><code>#{user.id}</code></td><td><div className="superadmin-user"><span>{user.username.slice(0, 1).toUpperCase()}</span><div><b>{user.username}</b><small>{user.role === "superadmin" ? "ROOT ACCESS" : "STANDARD ACCOUNT"}</small></div></div></td><td>{user.email || "--"}</td><td><span className={`role-badge ${user.role}`}>{user.role}</span></td><td>{user.created_at || "--"}</td><td><span className={user.last_login ? "login-state online" : "login-state"}><i />{user.last_login || "从未登录"}</span></td><td className="user-actions"><button type="button" className="quiet-button" onClick={() => { setTarget(user); setNewPassword(""); }}>重置密码</button>{user.role !== "superadmin" && <button type="button" className="danger-button compact" onClick={() => void removeUser(user)}><Trash2 size={13} /> 删除</button>}</td></tr>)}</tbody></table>{!loading && !filteredUsers.length && <p className="empty-note">未找到匹配的用户记录</p>}</div><footer><span>DATABASE STATUS: {loading ? "SYNCING" : "READY"}</span><span>DISPLAYING {filteredUsers.length} / {users.length}</span></footer></section></>
        : tab === "llm" ? <>
          <section className="superadmin-stats"><article><span>PROVIDERS</span><b>{providers.length}</b><i /></article><article><span>ENABLED</span><b>{providers.filter((item) => item.enabled).length}</b><i /></article><article><span>MODELS</span><b>{providers.reduce((sum, item) => sum + item.models.length, 0)}</b><i /></article><article className="danger"><span>WITH_TOOLS</span><b>{providers.filter((item) => item.enabled_tools.length).length}</b><i /></article></section>
          <section className="superadmin-database"><header><div><h2>LLM_PROVIDERS</h2><em>供应商 → 凭据 → 模型列表（每模型超参数）→ 内置工具</em></div><div className="superadmin-toolbar"><label><Search size={14} /><input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="搜索名称 / 供应商 / 模型…" /></label><button className="danger-button compact add-model" onClick={() => setEditor({ kind: "provider", provider: null })}><Plus size={14} /> 添加供应商</button></div></header><div className="superadmin-table-wrap"><table className="superadmin-table model-config-table"><thead><tr><th>状态</th><th>配置 / PROVIDER</th><th>API 地址</th><th>模型</th><th>原生工具</th><th>API Key</th><th>更新时间</th><th>操作</th></tr></thead><tbody>{visibleProviders.map((item) => <tr key={item.id}><td><span className={item.enabled ? "endpoint-state enabled" : "endpoint-state"}><i />{item.enabled ? "启用" : "停用"}</span></td><td><div className="superadmin-user"><span>AI</span><div><b>{item.name}</b><small>{item.provider} · {item.api_style}</small></div></div></td><td><code className="endpoint-url">{item.base_url}</code></td><td><div className="model-chips">{item.models.map((m) => <span key={m.name} className={`model-chip ${m.enabled ? "" : "off"}`} title={m.enabled ? "" : "已停用"}>{m.name}{m.vision ? " · 多模态" : ""}</span>)}</div></td><td><small className="tool-stack">{item.enabled_tools.length ? item.enabled_tools.join("、") : "—"}</small></td><td>{item.api_key_status === "invalid" ? <code className="key-invalid" title="加密密钥已丢失或轮换，请修改该配置并重新填写 API Key">密钥失效</code> : <code>{item.api_key_masked}</code>}</td><td>{item.updated_at || "--"}</td><td className="user-actions"><button className="quiet-button" onClick={() => setEditor({ kind: "provider", provider: item })}>修改</button><button className="danger-button compact" onClick={() => void removeProvider(item)}><Trash2 size={13} /> 删除</button></td></tr>)}</tbody></table>{!loading && !visibleProviders.length && <p className="empty-note">尚无供应商配置，请点击“添加供应商”</p>}</div><footer><span>SECRETS: ENCRYPTED AT REST</span><span>DISPLAYING {visibleProviders.length} / {providers.length}</span></footer></section>
        </>
        : tab === "embedding" ? <><section className="superadmin-stats"><article><span>EMBEDDING_TOTAL</span><b>{configs.length}</b><i /></article><article><span>ENABLED</span><b>{configs.filter((item) => item.enabled).length}</b><i /></article><article><span>WITH_API_KEY</span><b>{configs.filter((item) => item.has_api_key).length}</b><i /></article><article className="danger"><span>PROVIDERS</span><b>{new Set(configs.map((item) => item.provider)).size}</b><i /></article></section>
          <section className="superadmin-database"><header><div><h2>EMBEDDING_ENDPOINTS</h2><em>知识库向量模型；未配置时回退服务器 .env</em></div><div className="superadmin-toolbar"><label><Search size={14} /><input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="搜索名称 / 类型 / 地址…" /></label><button className="danger-button compact add-model" onClick={() => setEditor({ kind: "embedding", config: null })}><Plus size={14} /> 添加配置</button></div></header><div className="superadmin-table-wrap"><table className="superadmin-table model-config-table"><thead><tr><th>状态</th><th>配置 / PROVIDER</th><th>API 地址</th><th>模型</th><th>API Key</th><th>更新时间</th><th>操作</th></tr></thead><tbody>{visibleEmbeddings.map((item) => <tr key={item.id}><td><span className={item.enabled ? "endpoint-state enabled" : "endpoint-state"}><i />{item.enabled ? "启用" : "停用"}</span></td><td><div className="superadmin-user"><span>E</span><div><b>{item.name}</b><small>{item.provider} · {item.api_style}</small></div></div></td><td><code className="endpoint-url">{item.base_url}</code></td><td><small className="model-stack">{item.model_name}<br />DIM {item.dimensions}</small></td><td>{item.api_key_status === "invalid" ? <code className="key-invalid" title="加密密钥已丢失或轮换，请修改该配置并重新填写 API Key">密钥失效</code> : <code>{item.api_key_masked}</code>}</td><td>{item.updated_at || "--"}</td><td className="user-actions"><button className="quiet-button" onClick={() => setEditor({ kind: "embedding", config: item })}>修改</button><button className="danger-button compact" onClick={() => void removeConfig(item)}><Trash2 size={13} /> 删除</button></td></tr>)}</tbody></table>{!loading && !visibleEmbeddings.length && <p className="empty-note">尚无嵌入模型配置，请点击“添加配置”</p>}</div><footer><span>SECRETS: ENCRYPTED AT REST</span><span>DISPLAYING {visibleEmbeddings.length} / {configs.length}</span></footer></section></>
        : <>{platformUsage ? <>
          <UsageStatCards calls={platformUsage.calls} inputTokens={platformUsage.input_tokens} outputTokens={platformUsage.output_tokens} totalTokens={platformUsage.input_tokens + platformUsage.output_tokens} />
          <div className="usage-day-row tight"><UsageDayPicker days={usageDays} onChange={setUsageDays} /></div>
          <div className="usage-groups">
            <UsageGroupTable title="BY_USER" note="按用户分解的消耗；无用户归属的记录（CLI 本地任务）计入「本地 CLI」" rows={platformUsage.by_user} keyHeader="用户" totalTokens={platformUsage.input_tokens + platformUsage.output_tokens} />
            <UsageGroupTable title="BY_PROVIDER" note="按供应商配置分解的消耗" rows={platformUsage.by_provider} keyHeader="供应商配置" totalTokens={platformUsage.input_tokens + platformUsage.output_tokens} />
            <UsageGroupTable title="BY_MODEL" note="按模型名分解的消耗" rows={platformUsage.by_model} keyHeader="模型" totalTokens={platformUsage.input_tokens + platformUsage.output_tokens} />
          </div>
        </> : <p className="empty-note">加载平台用量数据…</p>}</>
      }
    </section>
    <Dialog.Root open={!!target} onOpenChange={(open) => !open && setTarget(null)}><Dialog.Portal><Dialog.Overlay className="overlay superadmin-reset-overlay" /><Dialog.Content className="modal superadmin-reset-modal"><Dialog.Title>重置用户密码</Dialog.Title><Dialog.Description>将立即使该用户当前所有登录状态失效。</Dialog.Description><form onSubmit={resetPassword}><label>用户<input value={target?.username || ""} disabled /></label><label>新密码（至少 8 位）<input value={newPassword} type="password" minLength={8} onChange={(e) => setNewPassword(e.target.value)} required autoFocus /></label><div className="modal-actions"><button type="button" className="quiet-button" onClick={() => setTarget(null)}>取消</button><button type="submit" className="danger-button">确认重置</button></div></form></Dialog.Content></Dialog.Portal></Dialog.Root>
    {editor?.kind === "provider" && <ProviderWizardDialog editing={editor.provider} catalog={catalog} onClose={() => setEditor(null)} onSaved={() => void loadData()} />}
    {editor?.kind === "embedding" && <ModelConfigDialog editing={editor.config} category="embedding" onClose={() => setEditor(null)} onSaved={() => void loadData()} />}
  </main>;
}

// 会话行独立 memo：accountStream / mission_end 只 patch 单个会话时，
// 其余行的 props（session 引用、selected、onSelect）不变即可跳过重渲染。
const SessionRow = memo(function SessionRow({
  session,
  selected,
  onSelect,
}: {
  session: Session;
  selected: boolean;
  onSelect: (id: string) => void;
}) {
  return (
    <button
      onClick={() => onSelect(session.id)}
      className={`session-row ${selected ? "selected" : ""}`}
    >
      <i className={sessionLightClass(session)} />
      <div>
        <b>{session.title || session.target || session.id.slice(0, 8)}</b>
        <small>
          {phaseLabel(session.phase)} · {session.target || "等待任务信息"}
        </small>
      </div>
    </button>
  );
});

function ConsoleApp() {
  const [ready, setReady] = useState(!!auth.get()),
    [theme, setTheme] = useState<ThemeMode>(() => {
      const stored = localStorage.getItem("lingshu_theme");
      return stored === "light" || stored === "liquid" ? stored : "dark";
    }),
    [sessions, setSessions] = useState<Session[]>([]),
    [hasMoreSessions, setHasMoreSessions] = useState(false),
    [loadingMoreSessions, setLoadingMoreSessions] = useState(false),
    [active, setActive] = useState(""),
    [view, setView] = useState<IntelView>("console"),
    [intelSession, setIntelSession] = useState(""),
    [eventStore, setEventStore] = useState<EventStore>(() => emptyEventStore()),
    [visibleCount, setVisibleCount] = useState(120),
    [historyHasMore, setHistoryHasMore] = useState(false),
    [detail, setDetail] = useState<Mission>({}),
    [text, setText] = useState(""),
    [autoScrollEnabled, setAutoScrollEnabled] = useState(
      () => localStorage.getItem("lingshu_auto_scroll") !== "0",
    ),
    [search, setSearch] = useState(""),
    [knowledge, setKnowledge] = useState(false),
    [tooling, setTooling] = useState(false),
    [mobileIntel, setMobileIntel] = useState(false),
    [missionContextOpen, setMissionContextOpen] = useState(false),
    [downloadOpen, setDownloadOpen] = useState(false),
    [rerunOpen, setRerunOpen] = useState(false),
    [rerunSource, setRerunSource] = useState<
      (Session & Record<string, unknown>) | null
    >(null),
    [pendingApproval, setPendingApproval] = useState<Record<
      string,
      unknown
    > | null>(null),
    [outgoingQueue, setOutgoingQueue] = useState<OutgoingMessage[]>([]);
  // 终态追问（QA）：每受理一次追问递增对应会话的计数，触发事件流重连
  const [qaTick, setQaTick] = useState<Record<string, number>>({});
  const [onboarding, setOnboarding] = useState(false),
    [newMissionSignal, setNewMissionSignal] = useState(0);
  const feedRef = useRef<HTMLElement>(null);
  const autoScroll = useRef(true);
  // target_info 触发的证据重取节流（≥8s 一次）
  const lastEvidenceFetchRef = useRef(0);
  const autoScrollEnabledRef = useRef(autoScrollEnabled);
  const sessionsRef = useRef<Session[]>([]);
  const eventsRef = useRef<Event[]>([]);
  const historyHasMoreRef = useRef(false);
  const oldestSeqRef = useRef(0);
  const loadingHistoryRef = useRef(false);
  const loadingSessionsRef = useRef(false);
  const visibleCountRef = useRef(visibleCount);
  const sentinelRef = useRef<HTMLDivElement>(null);
  const activeSessionRef = useRef(active);
  const outgoingQueueRef = useRef<OutgoingMessage[]>([]);
  const flushingOutgoingRef = useRef(false);
  const scrollFrameRef = useRef(0);
  // 稳定的会话选择回调：SessionRow memo 判等所需。
  const selectSession = useCallback((id: string) => setActive(id), []);
  const current = useMemo(
    () => sessions.find((s) => s.id === active),
    [sessions, active],
  );
  // active 在 render 阶段已经变化、清空 effect 尚未运行时，也绝不能渲染
  // 上一个会话的仓库。sessionId 是 EventStore 的硬隔离边界。
  const events = eventsForSession(eventStore, active);
  // 智能体活动面板：当前发言者 = 最后一个非系统/非操作员事件的作者。
  // 流式 delta 折叠更新尾部 item，因此专家一开始流式输出即翻转亮灯。
  const currentSpeaker = (() => {
    for (let i = events.length - 1; i >= 0; i--) {
      const key = agentOf(events[i]).agentKey;
      if (key && key !== "system" && key !== "user") return key;
    }
    return "";
  })();
  const toolEvents = eventStore.sessionId === active ? eventStore.toolItems : [];
  const phase = String(detail.phase || current?.phase || "");
  // 会话列表过滤结果按 (sessions, search) 记忆化：事件高频到达时避免每次
  // 渲染都重建过滤数组与拼接字符串。
  const filteredSessions = useMemo(
    () =>
      sessions.filter((s) =>
        `${s.title || ""} ${s.target || ""}`
          .toLowerCase()
          .includes(search.toLowerCase()),
      ),
    [sessions, search],
  );
  const approvalMeta = approvalStatusMeta(detail);
  const activeHypothesis = activeHypothesisOf(detail);
  const hypothesisStatus = String(activeHypothesis?.status || "proposed");
  const hypothesisConfidence = Math.round(
    Math.max(0, Math.min(1, Number(activeHypothesis?.confidence ?? 0))) * 100,
  );
  const fullTarget = String(detail.target || current?.target || "--");
  const fullGoal = String(detail.goal || current?.goal || "--");
  const modelName = String(
    detail.model_name || detail.model || current?.model_name || current?.model || "",
  ) || "默认模型";
  const intensityRaw = String(
    detail.thinking_intensity || current?.thinking_intensity || "medium",
  );
  const intensityLabel = {
    off: "无思考", low: "低思考强度", medium: "中等思考强度", high: "高思考强度",
  }[intensityRaw] || intensityRaw;
  const modelDisplay = modelName === "默认模型"
    ? "默认模型"
    : `${modelName} · ${intensityLabel}`;
  // 执行统计：轮次=专家派遣次数（standard 走 dispatch attempt，fast 走
  // Captain 的 begin_attempt）；步数=计划完成数/总数（fast 无计划，退回轮次）；
  // 工具=本会话工具调用条数；Token=本会话累计消耗（后端 session_usage 聚合）。
  const attemptCount = Array.isArray(detail.attempts) ? detail.attempts.length : 0;
  const planTotal = Array.isArray(detail.plan_items) ? detail.plan_items.length : 0;
  const planDone = planTotal
    ? detail.plan_items!.filter((item) => item.status === "completed").length
    : 0;
  const tokenUsage = (detail.token_usage || {}) as {
    total_tokens?: number; input_tokens?: number; output_tokens?: number;
    calls?: number;
  };
  const execStats = {
    rounds: attemptCount,
    steps: planTotal ? `${planDone}/${planTotal}` : String(attemptCount),
    toolCalls: toolEvents.length,
    tokens: Number(tokenUsage.total_tokens || 0),
  };
  const isLive = current?.is_live === true;
  // 当前查看会话的运行模式（创建时固化；顶栏仅展示，不再作为全局切换开关）
  const sessionRunMode: RunMode =
    targetInfoOf(current).run_mode === "fast" ? "fast" : "standard";
  activeSessionRef.current = active;
  sessionsRef.current = sessions;
  eventsRef.current = events;
  historyHasMoreRef.current = historyHasMore;
  visibleCountRef.current = visibleCount;
  const hiddenCount = Math.max(0, events.length - visibleCount);
  const renderedEvents = hiddenCount > 0 ? events.slice(-visibleCount) : events;
  const load = async (append = false) => {
    if (loadingSessionsRef.current) return;
    loadingSessionsRef.current = true;
    setLoadingMoreSessions(true);
    try {
      const offset = append ? sessionsRef.current.length : 0;
      const page = await api.sessions(offset, 30);
      const next = append
        ? [
            ...sessionsRef.current,
            ...page.sessions.filter(
              (item) => !sessionsRef.current.some((session) => session.id === item.id),
            ),
          ]
        : page.sessions;
      setSessions(next);
      setHasMoreSessions(page.hasMore);
      if (!activeSessionRef.current && next[0]) setActive(next[0].id);
    } catch {
      auth.clear();
      setReady(false);
    } finally {
      loadingSessionsRef.current = false;
      setLoadingMoreSessions(false);
    }
  };
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme === "light" ? "light" : "dark";
    localStorage.setItem("lingshu_theme", theme);
  }, [theme]);
  useEffect(() => {
    autoScrollEnabledRef.current = autoScrollEnabled;
    localStorage.setItem("lingshu_auto_scroll", autoScrollEnabled ? "1" : "0");
    if (autoScrollEnabled) {
      autoScroll.current = true;
      requestAnimationFrame(() => {
        const feed = feedRef.current;
        if (feed) feed.scrollTop = feed.scrollHeight;
      });
    }
  }, [autoScrollEnabled]);
  useEffect(() => {
    if (ready) void load();
  }, [ready]);
  // 首次登录引导：后端 onboarded 标记 + 本地完成标记双保险
  useEffect(() => {
    if (!ready || !auth.get()) return;
    if (localStorage.getItem("lingshu_onboarding_done") === "1") return;
    api.me().then((me) => {
      if (!me.onboarded || onboardingResumeStep() > 0) setOnboarding(true);
    }).catch(() => undefined);
  }, [ready]);
  // 引导续步：从向导跳去设置页添加模型后，回到控制台时重新展开向导
  // （onboarded 标记未写、resume 步 > 0 说明向导尚未完成）。
  useEffect(() => {
    if (view !== "console" || onboarding) return;
    if (localStorage.getItem("lingshu_onboarding_done") === "1") return;
    if (onboardingResumeStep() > 0) setOnboarding(true);
  }, [view, onboarding]);
  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void (async () => {
      for await (const event of accountStream(controller.signal)) {
        if (controller.signal.aborted) break;
        const kind = kindOf(event);
        const payload = dataOf(event);
        const sessionId = String(payload.session_id || event.session_id || "");
        if (!sessionId) continue;
        if (kind === "account_phase_change") {
          const nextPhase = String(payload.phase || "");
          setSessions((items) => items.map((item) =>
            item.id === sessionId
              ? {
                  ...item,
                  phase: nextPhase || item.phase,
                  is_live: !["completed", "failed", "cancelled"].includes(nextPhase),
                }
              : item,
          ));
          if (activeSessionRef.current === sessionId)
            setDetail((value) => ({ ...value, phase: nextPhase || value.phase }));
        } else if (kind === "account_session_title") {
          const title = String(payload.title || "");
          setSessions((items) => items.map((item) =>
            item.id === sessionId ? { ...item, title: title || item.title } : item,
          ));
        } else if (kind === "account_session_started") {
          void load();
        } else if (kind === "account_session_terminal") {
          const status = String(payload.status || "failed");
          setSessions((items) => items.map((item) =>
            item.id === sessionId
              ? {
                  ...item,
                  phase: status,
                  status,
                  is_live: false,
                  success: payload.success === true ? true : item.success,
                }
              : item,
          ));
        } else if (kind === "account_session_deleted") {
          setSessions((items) => items.filter((item) => item.id !== sessionId));
          if (activeSessionRef.current === sessionId) setActive("");
        }
      }
    })();
    const refreshVisible = () => {
      if (document.visibilityState === "visible") void load();
    };
    document.addEventListener("visibilitychange", refreshVisible);
    window.addEventListener("online", refreshVisible);
    return () => {
      controller.abort();
      document.removeEventListener("visibilitychange", refreshVisible);
      window.removeEventListener("online", refreshVisible);
    };
  }, [ready]);
  useEffect(() => {
    if (!active) return;
    const controller = new AbortController();
    autoScroll.current = autoScrollEnabledRef.current;
    const sessionId = active;
    setEventStore(emptyEventStore(sessionId));
    setVisibleCount(120);
    visibleCountRef.current = 120;
    setHistoryHasMore(false);
    historyHasMoreRef.current = false;
    oldestSeqRef.current = 0;
    setDetail({});
    setPendingApproval(null);
    api
      .session(sessionId)
      .then((r) => {
        if (
          !controller.signal.aborted &&
          activeSessionRef.current === sessionId
        ) setDetail({ ...r, ...((r.mission_state as Mission) || {}) });
      })
      .catch(() => {});
    api
      .approval(sessionId)
      .then((result) => {
        if (
          !controller.signal.aborted &&
          activeSessionRef.current === sessionId &&
          result.pending &&
          result.event
        )
          setPendingApproval(result.event);
      })
      .catch(() => {});
    (async () => {
      let afterSeq = 0;
      let pendingEvents: Event[] = [];
      let flushTimer = 0;
      const flushEvents = () => {
        flushTimer = 0;
        if (controller.signal.aborted || !pendingEvents.length) return;
        const batch = pendingEvents;
        pendingEvents = [];
        setEventStore((currentEvents) =>
          currentEvents.sessionId === sessionId
            ? mergeEventBatch(currentEvents, batch)
            : currentEvents,
        );
      };
      const enqueueEvent = (event: Event) => {
        pendingEvents.push(event);
        const eventKind = kindOf(event);
        if (eventKind.endsWith("_end") || eventKind === "error") {
          if (flushTimer) window.clearTimeout(flushTimer);
          flushEvents();
        } else if (!flushTimer) {
          // Markdown 自身按约 8 FPS 排版；事件仓库按 12.5 FPS 合并即可
          // 保持连续观感，并显著减少整页状态复制和 React 重渲染。
          flushTimer = window.setTimeout(flushEvents, 80);
        }
      };
      try {
        const history = await api.messages(sessionId, { limit: 200 });
        if (
          controller.signal.aborted ||
          activeSessionRef.current !== sessionId
        ) return;
        const historyEvents = history.messages || [];
        afterSeq = historyEvents.reduce(
          (maximum, event) => Math.max(maximum, Number(event.seq || 0)),
          0,
        );
        oldestSeqRef.current = history.oldestSeq;
        setHistoryHasMore(history.hasMore);
        setEventStore(
          normalizeEvents(
            [...historyEvents, ...(history.snapshots || [])],
            sessionId,
          ),
        );
      } catch (err) {
        if (!controller.signal.aborted) toast.error(String(err));
      }
      try {
        for await (const event of stream(
          sessionId,
          controller.signal,
          afterSeq,
        )) {
          if (
            controller.signal.aborted ||
            activeSessionRef.current !== sessionId ||
            (event.session_id && String(event.session_id) !== sessionId)
          ) continue;
          enqueueEvent(event);
          const payload = dataOf(event);
          const eventKind = kindOf(event);
          afterSeq = Math.max(afterSeq, Number(event.seq || 0));
          if (eventKind === "resync_required") {
            try {
              await new Promise((resolve) => window.setTimeout(resolve, 150));
              let more = true;
              while (more && !controller.signal.aborted) {
                const recovered = await api.messages(sessionId, {
                  afterSeq,
                  limit: 500,
                });
                const recoveredEvents = [
                  ...(recovered.messages || []),
                  ...(recovered.snapshots || []),
                ];
                for (const recoveredEvent of recoveredEvents) {
                  afterSeq = Math.max(afterSeq, Number(recoveredEvent.seq || 0));
                  enqueueEvent(recoveredEvent);
                }
                more = recovered.hasMore && (recovered.messages || []).length > 0;
              }
            } catch (error) {
              console.warn("实时历史补偿失败，将在下次续传时重试", error);
            }
            continue;
          }
          if (eventKind === "approval_required") {
            setPendingApproval(payload);
            const summary = dataOf(event).scan_summary;
            const approvalType = summary && typeof summary === "object"
              ? String((summary as Record<string, unknown>).approval_type || "exploitation")
              : "exploitation";
            // 处置授权不影响 exploitation/scope 状态徽章
            if (approvalType !== "containment") {
              setDetail((value) => approvalType === "scope"
                ? { ...value, scope_approval_status: "pending", scope_approval_decision: "" }
                : {
                    ...value,
                    exploitation_approved: false,
                    exploitation_approval_status: "pending",
                    exploitation_approval_decision: "",
                  });
            }
          }
          if (eventKind === "approval_resolved") {
            setPendingApproval(null);
            const decision = String(payload.decision || "");
            const approvalType = String(payload.approval_type || "exploitation");
            if (approvalType !== "containment") {
              setDetail((value) => approvalType === "scope"
                ? { ...value, scope_approval_status: payload.approved === true ? "approved" : "denied", scope_approval_decision: decision }
                : {
                    ...value,
                    exploitation_approved: payload.approved === true,
                    exploitation_approval_status: payload.approved === true
                      ? "approved"
                      : decision.includes("补充侦察") ? "recon_requested" : "denied",
                    exploitation_approval_decision: decision,
                  });
            }
          }
          if (eventKind === "report_ready")
            setDetail((value) => ({
              ...value,
              report_available: true,
              report_url: String(payload.url || ""),
            }));
          if (
            ["mission_end", "mission_cancelled", "session_deleted"].includes(
              eventKind,
            )
          )
            setSessions((currentSessions) =>
              currentSessions.map((session) =>
                session.id === sessionId
                  ? {
                      ...session,
                      is_live: false,
                      success:
                        eventKind === "mission_end"
                          ? payload.status === "completed" ||
                            payload.success === true
                          : session.success,
                    }
                  : session,
              ),
            );
          if (
            event.type === "plan_updated" ||
            event.event_type === "plan_updated"
          )
            setDetail((v) => ({
              ...v,
              plan_items: (payload.items as PlanItem[]) || v.plan_items,
              phase: String(payload.phase || v.phase || ""),
            }));
          if (
            event.type === "target_info" ||
            event.event_type === "target_info"
          ) {
            setDetail((v) => ({ ...v, ...payload }));
            // 证据记录随任务推进增长但无独立 SSE 事件：借 target_info
            // （每次证据登记附近都会推送）做节流重取，让证据/产物面板实时。
            const now = Date.now();
            if (
              activeSessionRef.current === sessionId &&
              now - lastEvidenceFetchRef.current > 8000
            ) {
              lastEvidenceFetchRef.current = now;
              void api
                .session(sessionId)
                .then((r) => {
                  if (
                    !controller.signal.aborted &&
                    activeSessionRef.current === sessionId
                  )
                    setDetail({
                      ...r,
                      ...((r.mission_state as Mission) || {}),
                    });
                })
                .catch(() => {});
            }
          }
        }
      } catch (err) {
        if (
          !controller.signal.aborted &&
          !String(err).includes("会话不存在或已结束")
        )
          console.warn("实时连接已结束", err);
      } finally {
        if (flushTimer) window.clearTimeout(flushTimer);
        flushEvents();
      }
    })();
    return () => controller.abort();
  }, [active, active ? qaTick[active] ?? 0 : 0]);
  useEffect(() => {
    const feed = feedRef.current;
    if (!feed || !autoScrollEnabled || !autoScroll.current) return;
    if (scrollFrameRef.current) return;
    scrollFrameRef.current = requestAnimationFrame(() => {
      scrollFrameRef.current = 0;
      const currentFeed = feedRef.current;
      if (currentFeed && autoScrollEnabledRef.current && autoScroll.current)
        currentFeed.scrollTop = currentFeed.scrollHeight;
    });
  }, [events, autoScrollEnabled]);
  useEffect(
    () => () => {
      if (scrollFrameRef.current) cancelAnimationFrame(scrollFrameRef.current);
    },
    [],
  );
  // 聊天懒加载：只渲染最近 visibleCount 条，向上滚动经哨兵分批加载更早历史
  const loadMoreEvents = useCallback(() => {
    if (loadingHistoryRef.current) return;
    const feed = feedRef.current;
    const previousHeight = feed ? feed.scrollHeight : 0;
    const currentLength = eventsRef.current.length;
    if (visibleCountRef.current < currentLength) {
      const nextCount = Math.min(visibleCountRef.current + 120, currentLength);
      visibleCountRef.current = nextCount;
      setVisibleCount(nextCount);
      requestAnimationFrame(() => {
        const nextFeed = feedRef.current;
        if (nextFeed) nextFeed.scrollTop += nextFeed.scrollHeight - previousHeight;
      });
      return;
    }
    if (!historyHasMoreRef.current || !oldestSeqRef.current) return;

    const sessionId = activeSessionRef.current;
    loadingHistoryRef.current = true;
    void api
      .messages(sessionId, { beforeSeq: oldestSeqRef.current, limit: 200 })
      .then((page) => {
        if (activeSessionRef.current !== sessionId) return;
        const olderEvents = page.messages || [];
        if (olderEvents.length) {
          setEventStore((currentStore) =>
            currentStore.sessionId === sessionId
              ? normalizeEvents(
                  [...olderEvents, ...currentStore.items],
                  sessionId,
                )
              : currentStore,
          );
          const nextVisibleCount = visibleCountRef.current + olderEvents.length;
          visibleCountRef.current = nextVisibleCount;
          setVisibleCount(nextVisibleCount);
          oldestSeqRef.current = page.oldestSeq || oldestSeqRef.current;
        }
        setHistoryHasMore(page.hasMore);
        historyHasMoreRef.current = page.hasMore;
        requestAnimationFrame(() => {
          const nextFeed = feedRef.current;
          if (nextFeed) nextFeed.scrollTop += nextFeed.scrollHeight - previousHeight;
        });
      })
      .catch((error) => toast.error(`读取更早记录失败：${String(error)}`))
      .finally(() => {
        loadingHistoryRef.current = false;
      });
  }, []);
  useEffect(() => {
    const sentinel = sentinelRef.current;
    const feed = feedRef.current;
    if (!sentinel || !feed || (events.length <= visibleCount && !historyHasMore)) return;
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries[0]?.isIntersecting) loadMoreEvents();
      },
      { root: feed, rootMargin: "180px 0px 0px" },
    );
    observer.observe(sentinel);
    return () => observer.disconnect();
  }, [visibleCount, events.length, historyHasMore, loadMoreEvents]);
  if (!ready)
    return (
      <>
        <LiquidGlassLayer />
        <Login onReady={() => setReady(true)} />
      </>
    );
  const flushOutgoing = async () => {
    if (flushingOutgoingRef.current) return;
    flushingOutgoingRef.current = true;
    try {
      while (outgoingQueueRef.current.length) {
        const item = outgoingQueueRef.current[0];
        try {
          const res = (await api.send(item.sessionId, item.content)) as {
            status?: string;
          } | null;
          if (res?.status === "qa_accepted" || res?.status === "turn_accepted") {
            // 终态会话被重新投入运行（对话式续跑）或进入复盘问答：重连该会话的
            // 事件流，实时接收新一轮的执行过程/回答。
            setQaTick((m) => ({
              ...m,
              [item.sessionId]: (m[item.sessionId] ?? 0) + 1,
            }));
            if (res.status === "turn_accepted") {
              // 续跑已受理：本地立即切成运行中。后端投影也已重开，但列表/详情
              // 要等下一次刷新才回读——不先切的话，状态灯还是"已完成"、停止
              // 按钮也不出现（用户会以为没启动）。
              const resumedId = item.sessionId;
              setSessions((items) =>
                items.map((entry) =>
                  entry.id === resumedId
                    ? { ...entry, is_live: true, status: "active" }
                    : entry,
                ),
              );
              setDetail((value) => (
                { ...value, is_live: true, status: "active" } as typeof value
              ));
            }
          }
          if (activeSessionRef.current === item.sessionId) {
            setEventStore((currentEvents) =>
              currentEvents.sessionId === item.sessionId
                ? mapEventStore(currentEvents, (event) =>
                    event.client_id === item.clientId
                      ? { ...event, delivery_state: "sent" }
                      : event,
                  )
                : currentEvents,
            );
          }
        } catch (err) {
          if (activeSessionRef.current === item.sessionId) {
            setEventStore((currentEvents) =>
              currentEvents.sessionId === item.sessionId
                ? mapEventStore(currentEvents, (event) =>
                    event.client_id === item.clientId
                      ? { ...event, delivery_state: "failed" }
                      : event,
                  )
                : currentEvents,
            );
          }
          toast.error(`指令发送失败：${String(err)}`);
        } finally {
          outgoingQueueRef.current.shift();
          setOutgoingQueue([...outgoingQueueRef.current]);
        }
      }
    } finally {
      flushingOutgoingRef.current = false;
      // 请求完成边界若恰好又入队，重新接管，保证队列不会遗漏。
      if (outgoingQueueRef.current.length) void flushOutgoing();
    }
  };
  const send = () => {
    const content = text.trim();
    if (!active || !content) return;
    // 页面可能通过局域网 HTTP 地址访问；这类非安全上下文不保证提供
    // crypto.randomUUID，不能让本地队列编号阻断整个发送入口。
    const clientId = `client:${Date.now()}:${Math.random().toString(36).slice(2, 10)}`;
    const sessionId = active;
    // 先落入本地队列、立即显示和清空输入框；网络取消/Agent 清理较慢时，
    // 操作员仍可连续补充多条情报，队列会按顺序提交给后端。
    outgoingQueueRef.current.push({ sessionId, content, clientId });
    setOutgoingQueue([...outgoingQueueRef.current]);
    setEventStore((currentEvents) => {
      const sessionStore = currentEvents.sessionId === sessionId
        ? currentEvents
        : emptyEventStore(sessionId);
      return mergeEventBatch(sessionStore, [{
        event_type: "user_message",
        agent_name: "user",
        content,
        client_id: clientId,
        delivery_state: "queued",
      }]);
    });
    setText("");
    void flushOutgoing();
  };
  const rerun = async () => {
    if (!active) return;
    try {
      const source = await api.session(active);
      setRerunSource(source);
      setRerunOpen(true);
    } catch (err) {
      toast.error(`无法读取原任务配置：${String(err)}`);
    }
  };
  const downloadArtifact = async (path: string) => {
    if (!active) return;
    try {
      const blob = await api.artifactFile(active, path);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = path.split("/").pop() || "artifact";
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      toast.error(`产物下载失败：${String(err)}`);
    }
  };
  const downloadReport = async () => {
    if (!active) return;
    try {
      const blob = await api.report(active);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `lingshu-report-${active}.pdf`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      toast.error(`报告下载失败：${String(err)}`);
    }
  };
  const downloadReportMarkdown = async () => {
    if (!active) return;
    try {
      const blob = await api.reportMarkdown(active);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `lingshu-report-${active}.md`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      toast.error(`Markdown 报告下载失败：${String(err)}`);
    }
  };
  const downloadJsonl = async () => {
    if (!active) return;
    try {
      const blob = await api.jsonl(active);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `${active}.jsonl`;
      anchor.click();
      URL.revokeObjectURL(url);
      toast.success("完整会话 JSONL 已导出");
    } catch (err) {
      toast.error(`JSONL 导出失败：${String(err)}`);
    }
  };
  return (
    <div className="console-shell">
      <LiquidGlassLayer />
      <div className="scanlines" />
      <div className="top-rail">
        <span>LINGSHU / AUTHORIZED SECURITY OPERATIONS</span>
        <span className="online">
          <i />
          SYSTEM ONLINE
        </span>
      </div>
      <div className={"app-frame with-nav " + (view !== "console" ? "page-mode" : "")}>
        <NavRail view={view} onChange={setView}
          onLogout={() => { auth.clear(); setReady(false); }}
          theme={theme}
          onToggleTheme={() => setTheme((currentTheme) =>
            currentTheme === "light" ? "dark"
              : currentTheme === "dark" ? "liquid" : "light",
          )}
        />
        {view === "console" && (
        <aside className="session-sidebar">
            <header>
              <NewMission
                onCreated={(id) => {
                  setActive(id);
                  void load();
                }}
                openSignal={newMissionSignal}
              />
            </header>
            <div className="session-search">
              <Search size={14} />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索目标或会话"
              />
            </div>
            <div className="session-list">
              <p className="session-count">
                <span>任务会话</span>
                <i aria-hidden="true" />
                <b>{filteredSessions.length}{hasMoreSessions ? "+" : ""}</b>
              </p>
              {filteredSessions.map((s) => (
                <SessionRow
                  key={s.id}
                  session={s}
                  selected={active === s.id}
                  onSelect={selectSession}
                />
              ))}
              {!search.trim() && hasMoreSessions && (
                <button
                  className="load-more-sessions"
                  type="button"
                  disabled={loadingMoreSessions}
                  onClick={() => void load(true)}
                >
                  {loadingMoreSessions ? "正在加载…" : "加载更多会话"}
                </button>
              )}
            </div>
        </aside>
        )}
        {view === "console" ? (
        <main className="mission-main">
          <header className="mission-header">
            <div className="mission-ident">
              {active && (
                <span
                  className={`mode-badge ${sessionRunMode === "fast" ? "fast" : ""}`}
                  title={
                    sessionRunMode === "fast"
                      ? "当前会话运行模式：快速模式（单指挥官调度，创建时固化）"
                      : "当前会话运行模式：标准模式（完整渗透工作流，创建时固化）"
                  }
                >
                  <Zap size={13} className={sessionRunMode === "fast" ? "" : "off"} />
                  {sessionRunMode === "fast" ? "FAST" : "STANDARD"}
                </span>
              )}
              {active && String(detail.mission_mode || "") === "mlps" && (
                <span
                  className="mode-badge ir-badge"
                  title="当前会话任务模式：等保测评（只读基线核查，逐单元判定）"
                >
                  等保
                </span>
              )}
              {active && String(detail.mission_mode || "") === "incident_response" && (
                <span
                  className="mode-badge ir-badge"
                  title="当前会话任务模式：应急响应（本地取证/日志/镜像分析，不进行远程范围扩展）"
                >
                  IR
                </span>
              )}
              <b>
                {current?.title ||
                  (detail.title as string) ||
                  current?.goal ||
                  (detail.goal as string) ||
                  "未选择任务"}
              </b>
            </div>
            <span className={`phase-chip ${phase}`}>{phaseLabel(phase)}</span>
            <div className="header-actions">
              {active && (
                <button
                  className="icon-button mission-context-open"
                  onClick={() => setMissionContextOpen(true)}
                  title="查看完整授权目标与任务要求"
                  aria-label="查看完整授权目标与任务要求"
                >
                  <FileText size={16} />
                </button>
              )}
              <button
                className={`icon-button mobile-intel-toggle ${mobileIntel ? "active" : ""}`}
                onClick={() => setMobileIntel((open) => !open)}
                title="查看任务情报与工具历史"
                aria-label="查看任务情报与工具历史"
                aria-expanded={mobileIntel}
              >
                <ClipboardList size={16} />
              </button>
              <button
                className={`auto-scroll-toggle ${autoScrollEnabled ? "enabled" : ""}`}
                onClick={() => setAutoScrollEnabled((enabled) => !enabled)}
                title={autoScrollEnabled ? "自动滚动：开启" : "自动滚动：关闭"}
                aria-label="自动滚动开关"
                aria-pressed={autoScrollEnabled}
              >
                <ArrowDown size={14} />
              </button>
              {active && (
                <button
                  className="report-download"
                  onClick={() => setDownloadOpen(true)}
                  title="下载任务产物：PDF / Markdown / 完整会话 JSONL"
                >
                  <FileDown size={14} />
                  下载
                </button>
              )}
              {active && isLive && (
                <button
                  className="stop"
                  onClick={async () => {
                    try {
                      await api.cancel(active);
                      setSessions((items) =>
                        items.map((item) =>
                          item.id === active
                            ? { ...item, is_live: false, phase: "cancelled" }
                            : item,
                        ),
                      );
                      setDetail((value) => ({
                        ...value,
                        phase: "cancelled",
                      }));
                      setPendingApproval(null);
                      toast.success("任务及后台 Agent 已全部停止");
                    } catch (err) {
                      toast.error(`停止失败：${String(err)}`);
                    }
                  }}
                >
                  <Square size={14} />
                  停止
                </button>
              )}
              {active && !isLive && (
                <button
                  className="rerun"
                  onClick={() => void rerun()}
                  title="沿用当前任务配置和上下文再次执行"
                >
                  <RotateCcw size={14} />
                  再次攻击
                </button>
              )}
              {active && (
                <button
                  className="icon-button danger"
                  onClick={() =>
                    api.remove(active).then(() => {
                      setActive("");
                      void load();
                    })
                  }
                >
                  <Trash2 size={16} />
                </button>
              )}
            </div>
          </header>
          <section className="mission-strip">
            <div className="mission-context-cell">
              <span>目标</span>
              <button
                type="button"
                className="mission-context-trigger"
                onClick={() => setMissionContextOpen(true)}
                title="查看完整授权目标与任务要求"
              >
                {fullTarget}
              </button>
            </div>
            <div className="mission-context-cell">
              <span>任务</span>
              <button
                type="button"
                className="mission-context-trigger"
                onClick={() => setMissionContextOpen(true)}
                title="查看完整授权目标与任务要求"
              >
                {fullGoal}
              </button>
            </div>
            <div className="mission-status-cell">
              <div className="mission-status-row">
                <span>审批</span>
                <b
                  className={`approval-state ${approvalMeta.tone}`}
                  title={String(detail.exploitation_approval_decision || approvalMeta.label)}
                >
                  {approvalMeta.label}
                </b>
                <i className="mission-status-sep" aria-hidden="true" />
                <span>模型</span>
                <b
                  className="mission-status-model"
                  title={`${modelName}｜思考强度: ${intensityLabel}`}
                >
                  {modelName}
                </b>
              </div>
              <div className="mission-status-row mission-stats">
                <span>轮次</span>
                <b title="专家派遣轮次（标准模式 dispatch 与快速模式 spawn_expert 都计入）">{execStats.rounds}</b>
                <span>步数</span>
                <b title="计划条目完成数 / 总数；无计划（快速模式）时显示派遣轮次">{execStats.steps}</b>
                <span>工具</span>
                <b title="本会话工具调用次数（含并行子命令批次）">{execStats.toolCalls}</b>
                <span>Token</span>
                <b
                  className="mission-token"
                  title={`本会话累计消耗：输入 ${tokenUsage.input_tokens ?? 0} / 输出 ${tokenUsage.output_tokens ?? 0}（${tokenUsage.calls ?? 0} 次模型调用）`}
                >
                  {formatTokenCount(execStats.tokens)}
                </b>
              </div>
            </div>
          </section>
          <section
            className="agent-feed"
            ref={feedRef}
            onScroll={(event) => {
              const feed = event.currentTarget;
              autoScroll.current =
                feed.scrollHeight - feed.scrollTop - feed.clientHeight < 96;
            }}
          >
            {(hiddenCount > 0 || historyHasMore) && (
              <div
                className="history-sentinel"
                ref={sentinelRef}
                onClick={loadMoreEvents}
              >
                <span>{hiddenCount > 0 ? `更早 ${hiddenCount} 条消息` : "加载更早历史"}</span>
                <small>{loadingHistoryRef.current ? "正在读取…" : "向上滚动或点击加载"}</small>
              </div>
            )}
            {renderedEvents.length ? (
              renderedEvents.map((event, i) => (
                <AgentCard
                  key={eventRenderKey(event, i)}
                  event={event}
                />
              ))
            ) : (
              <div className="empty-feed">
                <div>
                  <Bot size={38} />
                  <b>等待任务指令</b>
                  <p>选择会话，或从左侧启动一项授权安全测试。</p>
                </div>
              </div>
            )}
          </section>
          <footer className="command-bar">
            {outgoingQueue.length > 0 && (
              <div className="outgoing-queue" aria-live="polite">
                <b>待发送队列 · {outgoingQueue.length}</b>
                {outgoingQueue.map((item, index) => (
                  <div key={item.clientId}>
                    <span>{index === 0 ? "发送中" : `等待 ${index}`}</span>
                    <p>{item.content}</p>
                  </div>
                ))}
              </div>
            )}
            <div className="command-input-row">
              <span className="prompt">OPERATOR@LINGSHU:~$</span>
              <textarea
                value={text}
                onChange={(e) => setText(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    send();
                  }
                }}
                placeholder={
                  isLive
                    ? "输入任务指令或审批答复…"
                    : "继续对话：新指令会重开本任务并再执行一轮（会调工具与专家）…"
                }
                rows={1}
              />
              <button type="button" onClick={send} aria-label="发送消息">
                <Send size={17} />
              </button>
            </div>
          </footer>
        </main>
        ) : (
        <main className="page-main">
          {view === "dashboard" && (
            <DashboardView onOpenSession={(id) => { setView("console"); setActive(id); }} />
          )}
          {view === "assets" && (
            <AssetsView sessions={sessions} activeId={intelSession || active} onSelect={setIntelSession} />
          )}
          {view === "threats" && (
            <ThreatsView sessions={sessions} activeId={intelSession || active} onSelect={setIntelSession} />
          )}
          {view === "mapping" && (
            <MappingView sessions={sessions} activeId={intelSession || active} onSelect={setIntelSession} />
          )}
          {view === "c2" && (
            <C2View sessions={sessions} activeId={intelSession || active} onSelect={setIntelSession} />
          )}
          {view === "reports" && (
            <ReportsView sessions={sessions} activeId={intelSession || active} onSelect={setIntelSession} />
          )}
                  {view === "agent_settings" && <AgentSettingsView />}
          {view === "settings" && <UserSettingsPage />}
          {view === "tooling" && <ToolingView />}
          {view === "knowledge" && <KnowledgeView />}
        </main>
        )}
        {view === "console" && (
        <aside className={`intel-panel ${mobileIntel ? "mobile-open" : ""}`}>
          <button
            className="mobile-intel-close"
            onClick={() => setMobileIntel(false)}
            aria-label="关闭任务情报面板"
          >
            <X size={18} />
          </button>
          <div className="intel-grid">
            <section className="side-section status-card">
              <div className="side-title">
                <ShieldAlert size={15} />
                任务态势 <span className="live-dot" />
              </div>
              <div className="radar">
                <i />
                <i />
                <i />
                <b>{phaseLabel(phase)}</b>
              </div>
              {activeHypothesis ? (
                <article className={`hypothesis-focus ${hypothesisStatus}`}>
                  <header>
                    <span>当前验证假设</span>
                    <em>
                      {HYPOTHESIS_STATUS[hypothesisStatus] || hypothesisStatus}
                      {hypothesisConfidence > 0 ? ` · ${hypothesisConfidence}%` : ""}
                    </em>
                  </header>
                  <p>{String(activeHypothesis.statement || "假设内容尚未写入")}</p>
                  {activeHypothesis.next_validation && (
                    <small>
                      <b>下一步验证</b>
                      {String(activeHypothesis.next_validation)}
                    </small>
                  )}
                  <footer>
                    <span>支持证据 {activeHypothesis.supporting_evidence?.length || 0}</span>
                    <span>反对证据 {activeHypothesis.opposing_evidence?.length || 0}</span>
                  </footer>
                </article>
              ) : (
                <div className="hypothesis-empty">
                  <b>当前没有待验证假设</b>
                  <span>智能体提出或更新假设后将在此实时显示具体内容。</span>
                </div>
              )}
              {detail.flag && (
                <div className="flag-box">
                  FLAG<code>{detail.flag}</code>
                </div>
              )}
              {String(detail.mission_mode || "") === "incident_response" && (
                <div className="containment-status">
                  <header>
                    <span>处置授权</span>
                    <em className={detail.containment_approved ? "on" : ""}>
                      {detail.containment_approved ? "已授权" : "未授权"}
                    </em>
                  </header>
                  <p>
                    {detail.containment_approved
                      ? "创建任务时已授权：Agent 可在封闭动作目录内执行清除/加固/封禁，逐条留证与回滚，执行后自动只读复测。"
                      : "创建任务时未授权：Agent 只能预览处置方案，不会修改目标。需重跑任务并勾选「授权处置」。"}
                  </p>
                  {(() => {
                    const actions = (detail.containment_actions || []) as {
                      kind?: string; target?: string; remote?: boolean;
                      result?: { returncode?: number | null };
                      verification?: { passed?: boolean } | null;
                    }[];
                    if (!actions.length) return null;
                    return (
                      <div className="containment-actions-mini">
                        {actions.slice(-4).reverse().map((item, index) => {
                          const verified = item.verification?.passed === true;
                          return (
                            <div key={`${item.kind}:${item.target}:${index}`}>
                              <code>{String(item.kind || "—")}</code>
                              <span title={String(item.target || "")}>
                                {String(item.target || "—")}
                              </span>
                              <em className={verified ? "ok" : "bad"}>
                                {verified ? "复测通过" : "未通过"}
                              </em>
                            </div>
                          );
                        })}
                        {actions.length > 4 && (
                          <small>共 {actions.length} 条，完整记录见任务 JSON 审计链</small>
                        )}
                      </div>
                    );
                  })()}
                </div>
              )}
            </section>
            <section className="side-section activity-section">
              <div className="side-title">
                <Terminal size={15} />
                智能体活动
              </div>
              <div className="agent-roster">
                {Object.entries(AGENTS)
                  .filter(([n]) => !["system", "user"].includes(n))
                  .map(([name, a]) => {
                    const Icon = a.icon;
                    // 当前发言者 = 最后一个非系统事件（含流式 delta 折叠项）的作者。
                    // 对话切换角色即刻翻转，替代旧"最近 8 条窗口"的混合亮灯。
                    const activeAgent =
                      name === currentSpeaker &&
                      !["completed", "failed", "cancelled", "aborted"].includes(
                        String(phase || ""),
                      );
                    return (
                      <div key={name} className={activeAgent ? "working" : ""}>
                        <span className={a.tone}>
                          <Icon size={13} />
                        </span>
                        <b>
                          {name}
                          <em>{a.expert}</em>
                        </b>
                        <small>{activeAgent ? "工作中" : "待命"}</small>
                      </div>
                    );
                  })}
              </div>
            </section>
            <ToolHistoryPanel events={toolEvents} />
            <PlanPanel mission={detail} phase={phase} />
          </div>
        </aside>
        )}
        {mobileIntel && (
          <button
            className="mobile-intel-scrim"
            onClick={() => setMobileIntel(false)}
            aria-label="关闭任务情报面板"
          />
        )}
      </div>
      {onboarding && (
        <OnboardingWizard
          onClose={() => setOnboarding(false)}
          onStartFirstMission={() => setNewMissionSignal((n) => n + 1)}
          onOpenSettings={() => { setOnboarding(false); setView("settings"); }}
        />
      )}
      <MissionContextDialog
        open={missionContextOpen}
        onOpenChange={setMissionContextOpen}
        target={fullTarget}
        goal={fullGoal}
      />
      <Dialog.Root open={downloadOpen} onOpenChange={setDownloadOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="overlay" />
          <Dialog.Content className="modal">
            <Dialog.Title>
              <FileDown size={18} /> 下载任务产物
            </Dialog.Title>
            <Dialog.Description>
              选择要下载的产物格式；PDF 与 Markdown 报告在任务产出 Summary 后可用。
            </Dialog.Description>
            <div className="download-options">
              <button
                className="danger-button full"
                disabled={!detail.report_available}
                onClick={() => { setDownloadOpen(false); void downloadReport(); }}
              >
                <FileDown size={14} /> PDF 报告
              </button>
              <button
                className="danger-button full"
                disabled={!detail.markdown_available}
                onClick={() => { setDownloadOpen(false); void downloadReportMarkdown(); }}
              >
                <FileText size={14} /> Markdown 报告
              </button>
              <button
                className="danger-button full"
                onClick={() => { setDownloadOpen(false); void downloadJsonl(); }}
              >
                <FileDown size={14} /> 完整会话记录 JSONL
              </button>
            </div>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
      <RerunMission
        open={rerunOpen}
        source={rerunSource}
        onOpenChange={setRerunOpen}
        onCreated={(id) => {
          setActive(id);
          void load();
          toast.success("已启动再次攻击任务");
        }}
      />
      <ApprovalDialog
        request={pendingApproval}
        onDecision={async (decision, selection) => {
          if (!active) return;
          try {
            const result = (await api.approvalDecision(active, decision, selection)) as {
              status?: string;
            };
            if (result.status === "approval_already_resolved") {
              setPendingApproval(null);
              toast.info("该审批已处理");
              return;
            }
            setPendingApproval(null);
            const approvalKind = String(
              ((pendingApproval?.scan_summary as Record<string, unknown> | undefined)
                ?.approval_type) || "exploitation",
            );
            toast.success(
              decision === "批准"
                ? approvalKind === "containment"
                  ? "已授权处置执行"
                  : approvalKind === "scope" ? "已批准授权范围" : "已批准攻击阶段"
                : `已提交：${decision}`,
            );
          } catch (err) {
            toast.error(`审批提交失败：${String(err)}`);
            throw err;
          }
        }}
      />
    </div>
  );
}

export default function App() {
  const path = window.location.pathname.replace(/\/+$/, "");
  if (path === "/superadmin") return <SuperAdminPage />;
  if (path === "/settings") return <UserSettingsPage />;
  return <ConsoleApp />;
}
