"""Summary：在任务结束后总结完整会话并形成安全测试报告正文。"""
from agent.prompt_loader import load_prompt
from pathlib import Path

from agentscope.agent import Agent, ReActConfig
from Tools.tooling import StrictJSONToolkit

SUMMARY_EXPERT = "Mia - 对话总结与报告专家"

# 灵枢·利刃 安全测试报告模板 skill（相对本项目根目录）
REPORT_TEMPLATE_SKILL_DIR = str(
    Path(__file__).resolve().parent.parent / "Skills" / "pentest-report-template",
)

SUMMARY_SYS_PROMPT = load_prompt("SUMMARY")

# 模式专用模板：后端直接注入提示词。AgentScope 内置 `Skill` 工具只接受
# **技能名**（返回 SKILL.md），传 references/xxx.md 会返回
# SkillNotFoundError——模型没有文件读取工具，所以不能让它在 references
# 里自行找模板（2026-11-30 会话 5b268493 实际报错）。
_MODE_TEMPLATES = {
    "incident_response": "ir-report-template.md",
    "mlps": "mlps-report-template.md",
}


def _read_reference(name: str) -> str:
    path = Path(REPORT_TEMPLATE_SKILL_DIR) / "references" / name
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def build_summary_prompt(mission_mode: str = "") -> str:
    """系统提示词 + 按任务模式注入对应报告模板（IR / 等保）。"""
    prompt = SUMMARY_SYS_PROMPT
    reference = _MODE_TEMPLATES.get(str(mission_mode or "").strip())
    if not reference:
        return prompt
    template = _read_reference(reference)
    if not template:
        return prompt
    return (
        prompt
        + "\n\n## 附件：本次任务模式的报告模板（后端已注入，无需再用 Skill 工具读取）\n\n"
        + template
    )


def create_summary_agent(
    model,
    *,
    mission_mode: str = "",
    offloader=None,
    context_config=None,
    state=None,
) -> Agent:
    """创建只做总结、不调用任何外部工具的报告 Agent（加载灵枢·利刃报告模板 skill）。"""
    return Agent(
        name=SUMMARY_EXPERT,
        system_prompt=build_summary_prompt(mission_mode),
        model=model,
        toolkit=StrictJSONToolkit(
            skills_or_loaders=[REPORT_TEMPLATE_SKILL_DIR],
        ),
        react_config=ReActConfig(max_iters=5, interruption_raise_cancelled_error=True),
        offloader=offloader,
        context_config=context_config,
        state=state,
    )
