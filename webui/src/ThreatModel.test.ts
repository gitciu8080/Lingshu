import { describe, expect, it } from "vitest";
import {
  buildThreatTree, cleanEndpointPath, parseVerdict, topLevelOf,
  type ThreatChainStep, ThreatEndpoint, ThreatEvidence,
} from "./ThreatModel";

const EVIDENCE_LIMIT = 800;

function endpoint(overrides: Partial<ThreatEndpoint> & { id: string }): ThreatEndpoint {
  return {
    host: "10.0.0.5", port: 8080, scheme: "http", method: "GET", status: 200,
    title: "", params: [], source: "fast:recon", evidence_ids: [], ...overrides,
  };
}

function step(overrides: Partial<ThreatChainStep>): ThreatChainStep {
  return { timestamp: "2026-11-29T12:00:00+08:00", objective: "", report: "", ...overrides };
}

describe("cleanEndpointPath / topLevelOf", () => {
  it("截掉 Markdown 抽取带出的脏尾", () => {
    expect(cleanEndpointPath("/`、HTTP/2")).toBe("/");
    expect(cleanEndpointPath("/`")).toBe("/");
    expect(cleanEndpointPath("/render 渲染链引擎")).toBe("/render");
    expect(cleanEndpointPath("/admin/login（旧）")).toBe("/admin/login");
    expect(cleanEndpointPath("  /api/v1  ")).toBe("/api/v1");
  });
  it("保留干净的查询串并补齐前导斜杠", () => {
    expect(cleanEndpointPath("/search?q=词")).toBe("/search?q=词");
    expect(cleanEndpointPath("admin/login")).toBe("/admin/login");
    expect(cleanEndpointPath("")).toBe("/");
  });
  it("分组键取路径首段", () => {
    expect(topLevelOf("/admin/users/list")).toBe("/admin");
    expect(topLevelOf("/")).toBe("/");
    expect(topLevelOf("/api/v1/auth")).toBe("/api");
  });
});

describe("parseVerdict", () => {
  it("解析测评判定前缀并分档", () => {
    expect(parseVerdict("测评判定[身份鉴别-a]: 不符合（**身份鉴别-a: 不符合**）"))
      .toEqual({ unit: "身份鉴别-a", verdict: "不符合", tone: "err" });
    expect(parseVerdict("测评判定[安全审计]: 部分符合").tone).toBe("warn");
    expect(parseVerdict("测评判定[访问控制]: 符合").tone).toBe("ok");
    expect(parseVerdict("自由文本，无前缀")).toBeNull();
  });
});

describe("buildThreatTree", () => {
  it("按访问路径首段分组，端点带方法/状态徽章", () => {
    const tree = buildThreatTree({
      target: "10.0.0.5",
      endpoints: [
        endpoint({ id: "ep1", path: "/admin/login", method: "GET" }),
        endpoint({ id: "ep2", path: "/admin/upload", method: "POST", status: 403 }),
        endpoint({ id: "ep3", path: "/api/v1/info" }),
      ],
    });
    const tops = tree.children.map((child) => child.label);
    expect(tops).toEqual(["/admin", "/api"]);
    const admin = tree.children[0];
    expect(admin.badges.some((badge) => badge.text === "2 端点")).toBe(true);
    expect(admin.children.map((node) => node.label)).toEqual(["/admin/login", "/admin/upload"]);
    expect(admin.children[1].badges.some((badge) => badge.tone === "st-err")).toBe(true);
  });

  it("① objective 中路径 token 命中端点", () => {
    const tree = buildThreatTree({
      target: "10.0.0.5",
      endpoints: [endpoint({ id: "ep1", path: "/render", method: "GET" })],
      attack_chain: [step({ objective: "确认 /render 渲染链引擎与注入能力", cve: "CVE-2024-1234", report: "x".repeat(EVIDENCE_LIMIT) })],
    });
    const renderGroup = tree.children.find((child) => child.label === "/render");
    const vulns = renderGroup!.children[0].children;
    expect(vulns).toHaveLength(1);
    expect(vulns[0].badges.some((badge) => badge.text === "CVE-2024-1234")).toBe(true);
    expect(vulns[0].detail?.kind === "vuln" && vulns[0].detail.truncated).toBe(true);
  });

  it("② 无路径 token 时按最近 attack_report 证据桥接", () => {
    const evidence: ThreatEvidence = {
      id: "e1", kind: "attack_report", source: "Mike",
      summary: "攻击报告摘要", created_at: "2026-11-29T12:00:10+08:00",
    };
    const tree = buildThreatTree({
      target: "10.0.0.5",
      endpoints: [endpoint({ id: "ep1", path: "/api/data", evidence_ids: ["e1"] })],
      attack_chain: [step({ objective: "验证反序列化利用链（无路径描述）" })],
      evidence_records: [evidence],
    });
    const group = tree.children.find((child) => child.label === "/api")!;
    expect(group.children[0].children).toHaveLength(1);
    expect(group.children[0].children[0].detail?.kind === "vuln"
      && group.children[0].children[0].detail.evidence?.id).toBe("e1");
  });

  it("③ 时间窗外的证据不桥接，漏洞进入未关联组", () => {
    const tree = buildThreatTree({
      target: "10.0.0.5",
      endpoints: [endpoint({ id: "ep1", path: "/api/data", evidence_ids: ["e1"] })],
      attack_chain: [step({ objective: "验证反序列化", timestamp: "2026-11-29T09:00:00+08:00" })],
      evidence_records: [{
        id: "e1", kind: "attack_report", created_at: "2026-11-29T12:00:00+08:00",
      }],
    });
    const unassoc = tree.children.find((child) => child.label === "未关联路径的漏洞");
    expect(unassoc).toBeDefined();
    expect(unassoc!.children).toHaveLength(1);
  });

  it("无端点时退化为「未关联路径」组，不白屏", () => {
    const tree = buildThreatTree({
      target: "1.2.3.4",
      attack_chain: [step({ objective: "pwn 漏洞利用", cve: "CVE-2023-1" })],
      verdicts: [{ id: "f1", content: "测评判定[身份鉴别-a]: 不符合" }],
    });
    const labels = tree.children.map((child) => child.label);
    expect(labels).toContain("未关联路径的漏洞");
    expect(labels).toContain("测评判定（等保）");
    const verdictGroup = tree.children.find((child) => child.label === "测评判定（等保）")!;
    expect(verdictGroup.children[0].label).toBe("身份鉴别-a");
  });

  it("假设①：陈述中的路径 token 挂到对应端点下", () => {
    const tree = buildThreatTree({
      target: "10.0.0.5",
      endpoints: [endpoint({ id: "ep1", path: "/xmlrpc.php" })],
      hypotheses: [{
        id: "h1",
        statement: "目标 /xmlrpc.php 处于开启状态且未见访问限制，可放大口令校验并具备 SSRF 面",
        status: "testing",
      }],
    });
    const group = tree.children.find((child) => child.label === "/xmlrpc.php")!;
    const hyps = group.children[0].children.filter((node) => node.type === "hypothesis");
    expect(hyps).toHaveLength(1);
    expect(hyps[0].badges.some((badge) => badge.text === "验证中")).toBe(true);
  });

  it("假设②：支持证据 ID 经端点 evidence_ids 桥接", () => {
    const tree = buildThreatTree({
      target: "10.0.0.5",
      endpoints: [endpoint({ id: "ep1", path: "/api/data", evidence_ids: ["e1"] })],
      hypotheses: [{
        id: "h1", statement: "该接口存在未授权读取，无路径描述", status: "supported",
        supporting_evidence: ["e1"],
      }],
      evidence_records: [{ id: "e1", kind: "attack_report", summary: "报告" }],
    });
    const group = tree.children.find((child) => child.label === "/api")!;
    const hyps = group.children[0].children.filter((node) => node.type === "hypothesis");
    expect(hyps).toHaveLength(1);
    expect(hyps[0].detail?.kind === "hypothesis" && hyps[0].detail.supporting[0])
      .toMatchObject({ id: "e1" });
  });

  it("假设③：无路径且无证据桥接时进「威胁假设（未关联路径）」组", () => {
    const tree = buildThreatTree({
      target: "10.0.0.5",
      endpoints: [endpoint({ id: "ep1", path: "/admin" })],
      hypotheses: [
        { id: "h1", statement: "h1：附件是 32-bit PIE i386 ELF，可计算 PIE load base", status: "rejected" },
        { id: "h2", statement: "h2：本地配置文件弱口令可用于提权", status: "testing" },
      ],
    });
    const hypGroup = tree.children.find((child) => child.label === "威胁假设（未关联路径）");
    expect(hypGroup).toBeDefined();
    expect(hypGroup!.children).toHaveLength(2);
    expect(hypGroup!.children[0].badges.some((badge) => badge.text === "已排除")).toBe(true);
    expect(hypGroup!.children[0].label.startsWith("附件是")).toBe(true);
  });
});

describe("buildThreatTree 精确锚点", () => {
  it("锚点优先于路径 token 推测（同一份报告抽出的端点才算归属）", () => {
    const tree = buildThreatTree({
      target: "10.0.0.5",
      endpoints: [
        endpoint({ id: "ep1", path: "/admin/login" }),
        endpoint({ id: "ep2", path: "/api/v1/auth" }),
      ],
      attack_chain: [{
        // objective 提到 /admin，但锚点明确指向 ep2 → 以锚点为准
        objective: "验证 /admin 弱口令",
        report: "报告",
        endpoint_ids: ["ep2"],
        anchor_source: "report_extract",
      }],
    });
    const admin = tree.children.find((child) => child.label === "/admin")!;
    const api = tree.children.find((child) => child.label === "/api")!;
    expect(admin.children[0].children).toHaveLength(0);
    expect(api.children[0].children).toHaveLength(1);
    expect(api.children[0].children[0].badges.some((badge) => badge.text === "锚定")).toBe(true);
  });

  it("无锚点的旧任务仍走启发式回退（token 命中/未关联兜底）", () => {
    const tree = buildThreatTree({
      target: "10.0.0.5",
      endpoints: [endpoint({ id: "ep1", path: "/render" })],
      attack_chain: [
        { timestamp: "2026-11-01T10:00:00+08:00", objective: "确认 /render 渲染链", report: "x" },
        { timestamp: "2026-11-01T10:10:00+08:00", objective: "二进制侧信道分析（无路径）", report: "y" },
      ],
    });
    const renderGroup = tree.children.find((child) => child.label === "/render")!;
    expect(renderGroup.children[0].children).toHaveLength(1);
    const unassoc = tree.children.find((child) => child.label === "未关联路径的漏洞");
    expect(unassoc).toBeDefined();
    expect(unassoc!.children).toHaveLength(1);
    expect(renderGroup.children[0].children[0].badges.some((badge) => badge.text === "锚定")).toBe(false);
  });
});
