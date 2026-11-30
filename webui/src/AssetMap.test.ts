import { describe, expect, it } from "vitest";
import {
  aggregateHosts, buildMappingJson, exportMappingCsv, groupKey,
  toTopology, topPortDistribution, topServiceDistribution,
  type AssetIntelInput,
} from "./AssetMap";

function intel(overrides: Partial<AssetIntelInput> = {}): AssetIntelInput {
  return {
    target: "10.0.0.5",
    assets: [
      { id: "as1", host: "10.0.0.5", port: 22, service: "ssh OpenSSH 10.2p1", evidence_ids: ["e1"] },
      { id: "as2", host: "10.0.0.5", port: 8080, service: "http Uvicorn", evidence_ids: ["e1", "e2"] },
      { id: "as3", host: "10.0.0.9", port: 443, service: "https nginx", confidence: 0.9 },
      { id: "as4", host: "10.0.0.9", port: 8080, service: "http Uvicorn" },
    ],
    endpoints: [
      { id: "ep1", host: "10.0.0.5", path: "/", method: "GET" },
      { id: "ep2", host: "10.0.0.5", path: "/admin", method: "POST" },
    ],
    evidence_records: [
      { id: "e1", kind: "expert_report", summary: "侦察报告" },
      { id: "e2", kind: "attack_report", summary: "攻击报告" },
    ],
    ...overrides,
  };
}

describe("aggregateHosts", () => {
  it("按主机聚合端口、端点计数与证据并集", () => {
    const hosts = aggregateHosts(intel());
    expect(hosts.map((host) => host.host)).toEqual(["10.0.0.5", "10.0.0.9"]);
    const first = hosts[0];
    expect(first.ports.map((asset) => asset.port)).toEqual([22, 8080]);
    expect(first.endpointCount).toBe(2);
    expect(first.evidenceIds).toEqual(["e1", "e2"]);
    expect(first.serviceSummary).toContain("22 ssh");
    const second = hosts[1];
    expect(second.endpointCount).toBe(0);
    expect(second.evidenceIds).toEqual([]);
  });
  it("无主机资产时返回空数组", () => {
    expect(aggregateHosts({ assets: [] })).toEqual([]);
  });
});

describe("分布统计", () => {
  it("端口分布按计数排序", () => {
    const dist = topPortDistribution(intel());
    expect(dist[0]).toEqual({ key: "8080", count: 2 });
    expect(dist.map((d) => d.key)).toContain("22");
  });
  it("服务分布按首词聚合", () => {
    const dist = topServiceDistribution(intel());
    const http = dist.find((d) => d.key === "http");
    expect(http?.count).toBe(2);
    expect(dist.find((d) => d.key === "ssh")?.count).toBe(1);
  });
});

describe("groupKey", () => {
  it("IPv4 归 /24 网段，域名归末两段，单标签保留", () => {
    expect(groupKey("10.8.21.213")).toBe("10.8.21.0/24");
    expect(groupKey("www.jan16.cn")).toBe("jan16.cn");
    expect(groupKey("localhost")).toBe("localhost");
  });
});

describe("toTopology", () => {
  it("目标 → 分组 → 主机三层结构", () => {
    const tree = toTopology(intel());
    expect(tree.root.label).toBe("攻击目标");
    expect(tree.groups).toHaveLength(1);
    expect(tree.groups[0].node.label).toBe("10.0.0.0/24");
    expect(tree.groups[0].hosts).toHaveLength(2);
  });
  it("主机数超 cap 时生成「+N 更多」占位并保留完整分组名单", () => {
    const many = intel({
      assets: Array.from({ length: 10 }, (_, index) => ({
        id: `as${index}`, host: `10.0.0.${index + 1}`, port: 80, service: "http",
      })),
    });
    const tree = toTopology(many, { hostCap: 5 });
    expect(tree.groups[0].hosts).toHaveLength(5);
    expect(tree.groups[0].hidden).toBe(5);
    expect(tree.groups[0].node.groupHosts).toHaveLength(10);
  });
});

describe("导出", () => {
  it("CSV 带表头与 BOM，行数与资产一致", () => {
    const csv = exportMappingCsv(intel());
    expect(csv.charCodeAt(0)).toBe(0xfeff);
    const lines = csv.slice(1).split("\n");
    expect(lines[0]).toBe("host,port,service,source,confidence,first_seen,last_seen");
    expect(lines).toHaveLength(5);
    expect(lines[1]).toBe("10.0.0.5,22,ssh OpenSSH 10.2p1,,,,");
  });
  it("含逗号的字段被引号包裹", () => {
    const csv = exportMappingCsv(intel({
      assets: [{ id: "as1", host: "a,b", port: 80, service: "x" }],
    }));
    expect(csv).toContain('"a,b"');
  });
  it("JSON 全量包含 assets/endpoints/observers 与时间戳", () => {
    const data = JSON.parse(buildMappingJson(intel({
      observers: [{ ip: "1.2.3.4", role: "attacker-infra" }],
    })));
    expect(data.target).toBe("10.0.0.5");
    expect(data.assets).toHaveLength(4);
    expect(data.endpoints).toHaveLength(2);
    expect(data.observers).toHaveLength(1);
    expect(data.exported_at).toBeTruthy();
  });
});
