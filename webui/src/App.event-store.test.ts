import { beforeAll, describe, expect, it, vi } from "vitest";

let emptyEventStore: typeof import("./App").emptyEventStore;
let mergeEventInto: typeof import("./App").mergeEventInto;
let eventsForSession: typeof import("./App").eventsForSession;
let formatToolOutput: typeof import("./App").formatToolOutput;

beforeAll(async () => {
  const values = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value),
    removeItem: (key: string) => values.delete(key),
    clear: () => values.clear(),
  });
  ({ emptyEventStore, mergeEventInto, eventsForSession, formatToolOutput } =
    await import("./App"));
});

describe("formatToolOutput", () => {
  it("shell 结果把 stdout 顶到前面、元数据放末尾", () => {
    const formatted = formatToolOutput(JSON.stringify({
      command: "id", returncode: 0, stdout: "uid=0(root)\n", stderr: "",
    }));
    expect(formatted).toContain("uid=0(root)");
    expect(formatted).not.toContain('"stdout"');
    expect(formatted).toContain("[meta]");
    expect(formatted).toContain('"returncode":0');
  });

  it("stderr 单独成段，纯文本原样保留", () => {
    const formatted = formatToolOutput(JSON.stringify({
      returncode: 1, stdout: "", stderr: "permission denied",
    }));
    expect(formatted).toContain("[stderr]\npermission denied");
    expect(formatToolOutput("plain output\nline2")).toBe("plain output\nline2");
  });

  it("普通 JSON 对象/数组缩进展示", () => {
    expect(formatToolOutput('{"ok":true}')).toBe('{\n  "ok": true\n}');
    expect(formatToolOutput("[1,2]")).toBe("[\n  1,\n  2\n]");
  });
});

describe("Agent stream event isolation", () => {
  it("never exposes the previous session store after switching sessions", () => {
    const store = emptyEventStore("session-old");
    mergeEventInto(store, {
      event_type: "message",
      agent_name: "Attack",
      content: "旧会话最后一条消息",
    });

    expect(eventsForSession(store, "session-old")).toHaveLength(1);
    expect(eventsForSession(store, "session-new")).toEqual([]);
  });

  it("does not replace a completed Attack message with another block snapshot", () => {
    const store = emptyEventStore();
    mergeEventInto(store, {
      event_type: "text_end",
      agent_name: "Attack",
      block_id: "attack-old",
      full_text: "前一轮验证结论",
    });
    mergeEventInto(store, {
      event_type: "stream_snapshot",
      agent_name: "Attack",
      block_id: "attack-new",
      stream_type: "text",
      content: "中断前的部分新内容",
    });

    expect(store.items).toHaveLength(2);
    expect(store.items[0].content).toBe("前一轮验证结论");
    expect(store.items[1].content).toBe("中断前的部分新内容");
  });

  it("freezes an unfinished Attack block before a new block starts", () => {
    const store = emptyEventStore();
    mergeEventInto(store, {
      event_type: "text_start",
      agent_name: "Attack",
      block_id: "attack-first",
    });
    mergeEventInto(store, {
      event_type: "text_delta",
      agent_name: "Attack",
      block_id: "attack-first",
      delta: "必须保留的已有内容",
    });
    mergeEventInto(store, {
      event_type: "text_start",
      agent_name: "Attack",
      block_id: "attack-second",
    });
    mergeEventInto(store, {
      event_type: "text_delta",
      agent_name: "Attack",
      block_id: "attack-second",
      delta: "根据补充情报重新分析",
    });

    expect(store.items).toHaveLength(2);
    expect(store.items[0].content).toBe("必须保留的已有内容");
    expect(store.items[0].event_type).toBe("text_end");
    expect(store.items[1].content).toBe("根据补充情报重新分析");
  });

  it("merges the streamed tool_result into the existing tool entry", () => {
    const store = emptyEventStore();
    mergeEventInto(store, {
      event_type: "tool_call_start",
      agent_name: "Mike",
      tool_call_id: "call-1",
      tool_name: "scoped_shell",
    });
    mergeEventInto(store, {
      event_type: "tool_call_delta",
      agent_name: "Mike",
      tool_call_id: "call-1",
      delta: '{"command": "id"}',
    });
    mergeEventInto(store, {
      event_type: "tool_call_end",
      agent_name: "Mike",
      tool_call_id: "call-1",
      tool_name: "scoped_shell",
      output: "",
      result_returned: true,
      result_chars: 12,
    });
    mergeEventInto(store, {
      event_type: "tool_result",
      agent_name: "Mike",
      tool_call_id: "call-1",
      tool_name: "scoped_shell",
      output: "uid=0(root)\n",
      output_chars: 12,
      truncated: false,
      state: "success",
    });

    expect(store.toolItems).toHaveLength(1);
    const entry = store.toolItems[0];
    expect(entry.event_type).toBe("tool_call_end");
    expect(entry.output).toBe("uid=0(root)\n");
    expect(entry.output_chars).toBe(12);
    expect(entry.state).toBe("success");
    expect(entry.full_args).toBe('{"command": "id"}');
  });

  it("does not let a late empty tool_call_end wipe an earlier tool_result", () => {
    const store = emptyEventStore();
    mergeEventInto(store, {
      event_type: "tool_result",
      agent_name: "Mike",
      tool_call_id: "call-2",
      tool_name: "scoped_shell",
      output: "already streamed",
      output_chars: 16,
      truncated: false,
    });
    mergeEventInto(store, {
      event_type: "tool_call_end",
      agent_name: "Mike",
      tool_call_id: "call-2",
      tool_name: "scoped_shell",
      output: "",
      result_returned: true,
      result_chars: 0,
    });

    expect(store.toolItems).toHaveLength(1);
    expect(store.toolItems[0].output).toBe("already streamed");
  });

  it("deduplicates the persisted echo of an optimistic user message", () => {
    const store = emptyEventStore();
    mergeEventInto(store, {
      event_type: "user_message",
      agent_name: "user",
      client_id: "client-1",
      content: "补充情报",
      delivery_state: "queued",
    });
    mergeEventInto(store, {
      type: "user_message",
      content: "补充情报",
      seq: 42,
    });

    expect(store.items).toHaveLength(1);
    expect(store.items[0].content).toBe("补充情报");
  });

  it("ignores meta-only events that used to render as 「任务状态已更新」", () => {
    const store = emptyEventStore();
    // 长任务里每次工具调用都会发一条 tool_result_summary（agent 为空、内容是 JSON）
    for (let index = 0; index < 25; index += 1) {
      mergeEventInto(store, {
        event_type: "tool_result_summary",
        content: JSON.stringify({ tool: "scoped_shell", action_id: `x${index}`, tail: "…" }),
      });
    }
    // 端点/计划/目标信息/Agent 生命周期同样不进对话流
    mergeEventInto(store, { event_type: "endpoint_updated", content: "{}" });
    mergeEventInto(store, { event_type: "plan_updated", content: "{}" });
    mergeEventInto(store, { event_type: "target_info", content: "{}" });
    mergeEventInto(store, { event_type: "agent_reply_started", agent_name: "Alex" });
    mergeEventInto(store, { event_type: "agent_reply_finished", agent_name: "Alex" });

    expect(store.items).toHaveLength(0);

    // 真实对话事件仍然进入
    mergeEventInto(store, { event_type: "text_end", agent_name: "Alex", content: "结论" });
    expect(store.items).toHaveLength(1);
  });
});
