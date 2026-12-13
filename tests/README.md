# 测试目录

2026-12-14 完成测试整合：**108 个文件 → 24 个**（用例数不变，1016 项）。

## 按主题合并的模块

| 文件 | 来源文件数 | 覆盖范围 |
|------|-----------|---------|
| `test_ir_blue_team.py` | 5 | 应急响应、处置通道、IR 边界、containment 远程执行 |
| `test_hunt_detect.py` | 6 | Hunt/Detect 角色、取证预算、时间线、YARA |
| `test_standard_orchestration.py` | 5 | Orchestrator 派工、并行专家、governor |
| `test_standard_workflow.py` | 4 | 标准模式工作流改造、优化批次 O1-O13 |
| `test_regression_batches.py` | 11 | 压测回归、复盘修复批次 |
| `test_sessions_resident.py` | 7 | 会话生命周期、常驻容器、续跑/恢复 |
| `test_persistence.py` | 5 | session_store、TaskState、审计链、保留策略 |
| `test_assets_endpoints.py` | 4 | 资产台账、端点层、锚点 |
| `test_models.py` | 6 | 模型注册表、工厂、角色绑定 |
| `test_c2_channel.py` | 3 | C2 RPC、配置、已实施聚合 |
| `test_reports_summary.py` | 5 | Summary 预算、模板注入、PDF |
| `test_workbench.py` | 4 | CTF2/NSSCTF/AgWars 工作台 |
| `test_workspace.py` | 3 | Workspace 服务与受限工具 |
| `test_shell_tools.py` | 5 | shell 裁决、并行 shell、工具目录 |
| `test_memory.py` | 3 | 长期记忆检索与归档 |
| `test_tool_wrappers.py` | 9 | Volatility/SageMath/TonyDec/7z/AntSword/GDB |
| `test_agent_runtime_contract.py` | 4 | 上下文配置契约、压缩、端点分档 |
| `test_categorize.py` | 2 | 题型分类规则 |
| `test_verification.py` | 2 | 验证闭环与收尾闸门 |
| `test_misc_regressions.py` | 11 | 杂项回归（Flag 变体、token 用量、QA 等） |

## 保持独立

- `test_agentscope_service.py`（25 项，历史遗留错误来源）
- `test_web_stream_performance.py`（3 项，同上）
- `test_workspace_mode.py`（5 项，同上）
- `test_fast_mode.py`（11 项，独立保留便于快速定位）

## 约定

- 合并模块内每个来源段落以 `# ── 来源: <原文件名> ──` 注释分隔，便于回溯
- 重名顶层符号加 `_<来源模块>__<原名>` 前缀（绝不能产生 `test_*` 形式，否则会被 unittest 误收集）
- 合并后必须保证用例数与合并前一致：`python -m unittest discover -s tests -p "test_*.py"`
- 新增测试优先加入对应主题模块，不要恢复"一文件一测试"的碎片化结构
