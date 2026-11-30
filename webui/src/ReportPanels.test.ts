import { beforeAll, describe, expect, it, vi } from "vitest";

let parseManifest: typeof import("./ReportPanels").parseManifest;
let buildArtifactIndex: typeof import("./ReportPanels").buildArtifactIndex;
let classifyArtifact: typeof import("./ReportPanels").classifyArtifact;
let groupArtifacts: typeof import("./ReportPanels").groupArtifacts;
let isTextArtifact: typeof import("./ReportPanels").isTextArtifact;
let evidenceKinds: typeof import("./ReportPanels").evidenceKinds;
let filterEvidence: typeof import("./ReportPanels").filterEvidence;
let timelineEntries: typeof import("./ReportPanels").timelineEntries;

beforeAll(async () => {
  // api.ts 在模块顶层读 localStorage：先打桩再动态加载被测模块
  const values = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value),
    removeItem: (key: string) => values.delete(key),
    clear: () => values.clear(),
  });
  ({
    parseManifest, buildArtifactIndex, classifyArtifact,
    groupArtifacts, isTextArtifact, evidenceKinds, filterEvidence,
    timelineEntries,
  } = await import("./ReportPanels"));
});

const MANIFEST_TEXT = [
  JSON.stringify({
    timestamp: "2026-08-29T19:13:52+08:00", role: "recon", tool: "parallel_scoped_shell",
    command: "nmap -Pn -p 80 -sC target", started_at: "2026-08-29T19:13:52+08:00",
    finished_at: "2026-08-29T19:13:58+08:00", returncode: 0, timed_out: false,
    stdout: { path: "artifacts/recon/tool-0002/stdout.txt", bytes: 264 },
    stderr: { path: "artifacts/recon/tool-0002/stderr.txt", bytes: 0 },
    command_index: 1,
  }),
  "这不是 JSON 的坏行",
  "",
  JSON.stringify({
    timestamp: "2026-08-29T19:15:00+08:00", role: "attack", tool: "scoped_shell",
    command: "curl http://target/admin", returncode: 1, timed_out: false,
    stdout: { path: "artifacts/attack/tool-0001/stdout.txt", bytes: 120 },
  }),
  JSON.stringify({
    timestamp: "2026-08-29T19:16:00+08:00", role: "recon", tool: "webshot",
    url: "http://target/login", file: "artifacts/recon/screenshots/shot-target-1.png",
  }),
].join("\n");

describe("parseManifest", () => {
  it("逐行解析并跳过坏行与空行", () => {
    const entries = parseManifest(MANIFEST_TEXT);
    expect(entries).toHaveLength(3);
    expect(entries[0].role).toBe("recon");
    expect(entries[2].tool).toBe("webshot");
  });
  it("空输入返回空数组", () => {
    expect(parseManifest("")).toEqual([]);
  });
});

describe("buildArtifactIndex", () => {
  it("stdout/stderr/file 三种字段都建立映射", () => {
    const index = buildArtifactIndex(parseManifest(MANIFEST_TEXT));
    const stdout = index.get("artifacts/recon/tool-0002/stdout.txt");
    expect(stdout).toMatchObject({ role: "recon", command: "nmap -Pn -p 80 -sC target", returncode: 0 });
    expect(index.get("artifacts/recon/tool-0002/stderr.txt")).toBeDefined();
    const shot = index.get("artifacts/recon/screenshots/shot-target-1.png");
    expect(shot).toMatchObject({ tool: "webshot", command: "http://target/login" });
  });
});

describe("classifyArtifact", () => {
  it("覆盖全部路径模式", () => {
    expect(classifyArtifact("artifacts/recon/tool-0002/stdout.txt"))
      .toEqual({ category: "tool", role: "recon", seq: "0002", file: "stdout.txt" });
    expect(classifyArtifact("artifacts/attack/screenshots/shot-x-2.png").category).toBe("screenshot");
    expect(classifyArtifact("artifacts/reserve/ida_databases/CCC-50b4.i64").category).toBe("ida");
    expect(classifyArtifact("input/reverse_3.exe")).toEqual({ category: "upload", file: "reverse_3.exe" });
    expect(classifyArtifact("artifacts/manifest.jsonl").category).toBe("internal");
    expect(classifyArtifact("mission/checkpoint.json").category).toBe("internal");
    expect(classifyArtifact("data/whatever.db").category).toBe("internal");
    expect(classifyArtifact("misc/loose.bin").category).toBe("other");
  });
});

describe("groupArtifacts", () => {
  const artifacts = [
    { path: "artifacts/recon/tool-0002/stdout.txt", size: 264 },
    { path: "artifacts/recon/tool-0002/stderr.txt", size: 0 },
    { path: "artifacts/attack/tool-0001/stdout.txt", size: 120 },
    { path: "artifacts/recon/screenshots/shot-target-1.png", size: 40960 },
    { path: "artifacts/manifest.jsonl", size: 512 },
    { path: "mission/checkpoint.json", size: 1024 },
    { path: "input/sample.zip", size: 2048 },
  ];
  it("按角色分组调用，命令与返回码来自 manifest", () => {
    const groups = groupArtifacts(artifacts, buildArtifactIndex(parseManifest(MANIFEST_TEXT)));
    const recon = groups.find((group) => group.kind === "calls" && group.role === "recon");
    if (recon?.kind !== "calls") throw new Error("recon calls group missing");
    expect(recon.roleLabel).toBe("侦察 recon");
    expect(recon.calls).toHaveLength(1);
    expect(recon.calls[0].command).toBe("nmap -Pn -p 80 -sC target");
    expect(recon.calls[0].files.map((file) => file.path.split("/").pop()))
      .toEqual(["stderr.txt", "stdout.txt"]);
  });
  it("截图/上传/系统文件各成组", () => {
    const groups = groupArtifacts(artifacts, new Map());
    const titles = groups.map((group) => group.kind === "files" ? group.title : `calls:${group.role}`);
    expect(titles).toContain("页面截图");
    expect(titles).toContain("用户上传");
    expect(titles).toContain("系统与数据");
    expect(titles).not.toContain("IDA 数据库");
  });
  it("manifest 缺失时降级：调用组命令为空但不丢文件", () => {
    const groups = groupArtifacts(
      [{ path: "artifacts/attack/tool-0001/stdout.txt", size: 10 }], new Map());
    const attack = groups.find((group) => group.kind === "calls");
    if (attack?.kind !== "calls") throw new Error("attack calls group missing");
    expect(attack.calls[0].command).toBe("");
    expect(attack.calls[0].files).toHaveLength(1);
  });
});

describe("isTextArtifact", () => {
  it("工具输出/日志/配置/代码走在线预览", () => {
    expect(isTextArtifact("artifacts/recon/tool-0001/stdout.txt")).toBe(true);
    expect(isTextArtifact("artifacts/attack/tool-0002/stderr.txt")).toBe(true);
    expect(isTextArtifact("artifacts/recon/tool-0003/scan.log")).toBe(true);
    expect(isTextArtifact("artifacts/recon/tool-0004/result.jsonl")).toBe(true);
    expect(isTextArtifact("reports/final-report.md")).toBe(true);
    expect(isTextArtifact("input/exploit.py")).toBe(true);
    expect(isTextArtifact("input/config.env")).toBe(true);
  });
  it("报告/截图/数据库/二进制/压缩包保持下载", () => {
    expect(isTextArtifact("reports/final-report.pdf")).toBe(false);
    expect(isTextArtifact("artifacts/recon/screenshots/shot-1.png")).toBe(false);
    expect(isTextArtifact("artifacts/reverse/ida_databases/task.i64")).toBe(false);
    expect(isTextArtifact("input/sample.zip")).toBe(false);
    expect(isTextArtifact("input/exploit.bin")).toBe(false);
    expect(isTextArtifact("input/no-extension")).toBe(false);
  });
});

describe("evidence 筛选", () => {
  const records = [
    { id: "e1", kind: "attack_report", source: "Mike", summary: "SQL 注入验证成功" },
    { id: "e2", kind: "expert_report", source: "Ethan", summary: "端口扫描完成" },
    { id: "e3", kind: "attack_report", source: "Mike", summary: "弱口令爆破" },
  ];
  it("按 kind 聚合计数", () => {
    const kinds = evidenceKinds(records);
    expect(kinds[0]).toEqual({ kind: "attack_report", label: "攻击报告", count: 2 });
    expect(kinds[1].label).toBe("侦察报告");
  });
  it("kind + 关键词双重过滤", () => {
    expect(filterEvidence(records, "attack_report", "")).toHaveLength(2);
    expect(filterEvidence(records, "", "弱口令")).toHaveLength(1);
    expect(filterEvidence(records, "expert_report", "弱口令")).toHaveLength(0);
  });
});

describe("timelineEntries", () => {
  const attempts = [
    {
      id: "a2", action_type: "attack", agent: "Mike", target: "10.0.0.5",
      status: "failure", started_at: "2026-11-30T10:05:00+08:00",
      completed_at: "2026-11-30T10:05:12+08:00", evidence_ids: ["e2"],
      result_summary: "爆破失败",
    },
    {
      id: "a1", action_type: "recon", agent: "Ethan", target: "10.0.0.5",
      status: "success", started_at: "2026-11-30T10:00:00+08:00",
      completed_at: "2026-11-30T10:01:30+08:00", evidence_ids: ["e1"],
      information_gain: "high",
    },
  ];
  const statusById = new Map([["e1", "verified"], ["e2", "failed"]]);

  it("按开始时间升序排成叙事并计算耗时", () => {
    const entries = timelineEntries(attempts, statusById);
    expect(entries.map((entry) => entry.id)).toEqual(["a1", "a2"]);
    expect(entries[0].duration).toBe("90s");
    expect(entries[1].duration).toBe("12s");
  });
  it("经 evidence_ids 桥接验证状态计数", () => {
    const entries = timelineEntries(attempts, statusById);
    expect(entries[0].verifiedCount).toBe(1);
    expect(entries[0].failedCount).toBe(0);
    expect(entries[1].failedCount).toBe(1);
    expect(entries[1].verifiedCount).toBe(0);
  });
  it("无 evidence_ids 时验证计数为 0", () => {
    const entries = timelineEntries([{ id: "a3", status: "running" }], statusById);
    expect(entries[0].verifiedCount).toBe(0);
    expect(entries[0].failedCount).toBe(0);
    expect(entries[0].duration).toBe("—");
  });
});
