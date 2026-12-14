"""fast 指挥官预算与专家补轮：8734a1cf（pwdFree 堆题）复盘回归。"""
from __future__ import annotations

import unittest

from main import (
    _ITER_BUDGET_MAX_CAPTAIN, _ITER_BUDGET_MAX, _max_react_iters,
)
from Tools.tooling import (
    _EXPERT_CONTINUE_ITERS, _EXPERT_WRAPUP_ITERS, _WAIT_EXEMPT_LIMIT,
    exempt_wait_iteration, wait_exempt_used,
)


class CaptainBudgetTest(unittest.TestCase):
    """A：指挥官预算接入公式（原为硬编码 15 轮）。"""

    def test_captain_in_budget_table(self) -> None:
        for kind in ("network", "archive", "single_file", "directory"):
            value = _max_react_iters(kind, "captain", "complex", 0, "min")
            self.assertGreater(value, 15, f"{kind} 指挥官预算不应低于原硬编码 15")

    def test_captain_can_exceed_general_cap(self) -> None:
        # 通用上限 40；指挥官单独放宽到 _ITER_BUDGET_MAX_CAPTAIN
        value = _max_react_iters("network", "captain", "complex", 8, "max")
        self.assertGreaterEqual(value, _ITER_BUDGET_MAX)
        self.assertLessEqual(value, _ITER_BUDGET_MAX_CAPTAIN)

    def test_captain_reaches_hard_problem_budget(self) -> None:
        # 复杂网络目标 + Max 思考档：pwdFree 这类题应拿到 35+ 轮
        self.assertGreaterEqual(
            _max_react_iters("network", "captain", "complex", 0, "max"), 35,
        )

    def test_simple_complexity_still_capped_low(self) -> None:
        self.assertLessEqual(
            _max_react_iters("directory", "captain", "simple", 0, "min"), 24,
        )


class WaitExemptionTest(unittest.TestCase):
    """B：check_experts(wait=true) 等待期间不消耗迭代预算。"""

    def _state(self, cur_iter: int, reply_id: str = "r1"):
        from types import SimpleNamespace

        return SimpleNamespace(
            session_id="s1",
            reply_context=SimpleNamespace(cur_iter=cur_iter, reply_id=reply_id),
        )

    def test_wait_decrements_iter(self) -> None:
        # 豁免计数是模块级字典（AgentState 是 pydantic 模型不能挂属性），
        # 各用例必须用独立 reply_id，否则会读到别的用例留下的计数。
        state = self._state(5, reply_id="r-decrement")
        exempt_wait_iteration(state)
        self.assertEqual(state.reply_context.cur_iter, 4)
        self.assertEqual(wait_exempt_used(state), 1)

    def test_never_goes_below_zero(self) -> None:
        state = self._state(0, reply_id="r-zero")
        exempt_wait_iteration(state)
        self.assertEqual(state.reply_context.cur_iter, 0)

    def test_capped_to_prevent_infinite_loop(self) -> None:
        # 每轮都调 check_experts 时，豁免有总量上限，否则 cur_iter 卡死
        state = self._state(0, reply_id="r-cap")
        for _ in range(_WAIT_EXEMPT_LIMIT + 10):
            state.reply_context.cur_iter = 50
            exempt_wait_iteration(state)
        self.assertEqual(wait_exempt_used(state), _WAIT_EXEMPT_LIMIT)
        state.reply_context.cur_iter = 50
        exempt_wait_iteration(state)
        self.assertEqual(state.reply_context.cur_iter, 50)  # 已停止豁免

    def test_new_reply_resets_counter(self) -> None:
        state = self._state(0, reply_id="r-a-reset")
        for _ in range(_WAIT_EXEMPT_LIMIT):
            state.reply_context.cur_iter = 10
            exempt_wait_iteration(state)
        state.reply_context.reply_id = "r-b"
        state.reply_context.cur_iter = 10
        exempt_wait_iteration(state)
        self.assertEqual(state.reply_context.cur_iter, 9)  # 新 reply 重新计数

    def test_missing_state_is_safe(self) -> None:
        exempt_wait_iteration(None)   # 不抛异常


class ExpertContinuationBudgetTest(unittest.TestCase):
    """C：专家撞 max_iters 后先给"继续轮"，再给"收口轮"。"""

    def test_continue_budget_allows_tool_use(self) -> None:
        # 继续轮必须够大：要能写 exploit 并跑通
        self.assertGreaterEqual(_EXPERT_CONTINUE_ITERS, 10)

    def test_wrapup_budget_is_bounded(self) -> None:
        # 收口轮只写报告，不应再烧满一轮
        self.assertLessEqual(_EXPERT_WRAPUP_ITERS, 6)
        self.assertLess(_EXPERT_WRAPUP_ITERS, _EXPERT_CONTINUE_ITERS)


if __name__ == "__main__":
    unittest.main()
