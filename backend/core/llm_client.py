"""OpenAI 兼容 LLM 客户端（httpx 手写，零重依赖）。

硬约束：base_url + /v1/chat/completions + json_mode；允许注入 FakeLLM 离线测试。
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import httpx

from backend.core.models import LLMResponse

logger = logging.getLogger("llm_client")


class LLMError(Exception):
    """LLM 调用失败（网络/HTTP/解析）。"""


def extract_json(content: str) -> dict | None:
    """从 LLM 输出中鲁棒提取 JSON 对象。

    优先整段 json.loads；失败则用正则抓取首个 { ... } 块再解析。
    """
    if not content:
        return None
    stripped = content.strip()
    # 去掉可能的 ```json ... ``` 代码块围栏
    if stripped.startswith("```"):
        stripped = stripped.strip("`")
        if stripped.startswith("json"):
            stripped = stripped[4:]
        stripped = stripped.strip()
    try:
        data = json.loads(stripped)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        pass
    # 正则抓取首个 JSON 对象
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end != -1 and end > start:
        try:
            data = json.loads(stripped[start : end + 1])
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None
    return None


class HttpLLMClient:
    """OpenAI 兼容 HTTP 客户端（httpx.AsyncClient）。"""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        timeout: float = 60.0,
        max_retries: int = 8,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.max_retries = max_retries

    def _endpoint(self) -> str:
        return f"{self.base_url}/chat/completions"

    async def chat(
        self,
        messages: list[dict],
        json_mode: bool = False,
        temperature: float = 0.2,
        max_tokens: int | None = None,
        disable_thinking: bool = False,
    ) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
        }
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        # deepseek-v4-flash 为推理模型：不关闭 thinking 时 reasoning_tokens 会
        # 挤占 max_tokens，小预算下 content 直接为空（finish=length）。评测场景
        # 需要稳定 JSON 决策输出，默认关闭思考以换取确定性（P1-B 实测 16s→1s）。
        if disable_thinking:
            payload["thinking"] = {"type": "disabled"}
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.post(self._endpoint(), json=payload, headers=headers)
                resp.raise_for_status()
                data = resp.json()
                content = data["choices"][0]["message"]["content"]
                return LLMResponse(
                    content=content,
                    raw=data,
                    finish_reason=data.get("choices", [{}])[0].get("finish_reason"),
                    usage=data.get("usage"),
                )
            except (httpx.HTTPError, KeyError, json.JSONDecodeError) as e:
                last_error = e
                logger.warning("LLM 调用失败 attempt=%d type=%s error=%r", attempt + 1, type(e).__name__, e)
                if attempt < self.max_retries:
                    # 指数退避 + jitter：1/2/4/8/16/32/60s 上限，处理 deepseek 长时连接失败
                    import random
                    backoff = min(2 ** attempt, 60) * (0.8 + 0.4 * random.random())
                    logger.info("LLM 重试退避 %.1fs (attempt=%d)", backoff, attempt + 1)
                    await asyncio.sleep(backoff)
        # 非空诊断：部分 httpx 异常的 str() 为空，必须用 type+repr 保证信息可见
        diag = f"{type(last_error).__name__}: {last_error!r}" if last_error is not None else "未知错误（无异常对象）"
        raise LLMError(f"LLM 调用失败（已重试 {self.max_retries} 次）: {diag}") from last_error
