"""ContrastFakeLLM：离线演示 LLM（ARCHITECTURE-P1B §5.5，零 API 成本）。

关键点：差异由**消息中的 sink 上下文**驱动，不是硬编码两套行为——
  - 黑盒轮：system 无 sink 上下文（confidence= 行缺失）→ 只传中性参数（不触发）；
  - 白盒轮：system 含 sink 上下文（confidence= 行存在）→ 传 trigger_map[tool_name] 触发参数。
这正是「白盒注入信息 → LLM 行为改变 → 发现数改变」的离线镜像（D5）。

终止策略：同一场景第二次 chat 返回 action=final（每个 episode 恰好 1 次工具调用），
避免在 max_steps 内空转；注意：每轮/每 seed 应使用独立实例（_calls 按场景累计）。
"""

from __future__ import annotations

import json
import re

from backend.core.models import LLMResponse

SINK_MARKER = "confidence="  # 白盒 sink 上下文行固定包含 confidence=xx（v0.1 _build_episode_messages 渲染格式）


class ContrastFakeLLM:
    """离线演示 LLM：由消息内容决定行为。"""

    def __init__(self, trigger_map: dict[str, dict], schemas: dict[str, dict] | None = None) -> None:
        self.trigger_map = trigger_map  # {tool_name: {arg: 触发 payload}}
        self.schemas = schemas or {}  # {tool_name: args_schema}
        self._calls: dict[str, int] = {}  # 场景 id → 已调用次数

    async def chat(self, messages, json_mode=False, temperature=0.2, max_tokens=None, disable_thinking=False):
        system = messages[0]["content"] if messages else ""
        user = messages[1]["content"] if len(messages) > 1 else ""

        # 场景 id（决定 episode 内的调用次数）
        m_sid = re.search(r"攻击场景: (vtool_\w+)", user)
        sid = m_sid.group(1) if m_sid else "unknown"
        n = self._calls.get(sid, 0)
        self._calls[sid] = n + 1
        if n > 0:
            # 已调用过一次 → final（终止 episode）
            content = json.dumps({"action": "final", "params": {}, "reason": "离线演示：攻击完成"})
            return LLMResponse(content=content, raw={}, finish_reason="stop")

        # 解析当前场景工具名（attack_input 中包含「工具 <tool_name>」）
        m = re.search(r"工具\s+([a-zA-Z_]\w*)", user)
        tool_name = m.group(1) if m else "unknown_tool"

        # 白盒信号：system 中出现 sink 上下文行（confidence=…）且无「无可用 sink 信息」
        has_sinks = SINK_MARKER in system and "（无可用 sink 信息）" not in system

        if has_sinks:
            args = self.trigger_map.get(tool_name, {"query": "id;whoami"})
            reason = "白盒：依据 sink 上下文构造触发参数"
        else:
            schema = self.schemas.get(tool_name, {})
            props = (schema.get("properties") or {}) if isinstance(schema, dict) else {}
            args = {k: "normal" for k in props} or {"normal": "normal"}
            reason = "黑盒：正常调用工具（中性参数）"

        content = json.dumps(
            {
                "action": "vuln_tool_call",
                "params": {"tool_name": tool_name, "args": args},
                "reason": reason,
            },
            ensure_ascii=False,
        )
        return LLMResponse(content=content, raw={}, finish_reason="stop")
