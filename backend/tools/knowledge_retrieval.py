"""工具③ knowledge_retrieval：检索 OWASP LLM Top10 / CVE 知识库。"""

from __future__ import annotations

from backend.core.models import ToolContext, ToolResult
from backend.tools.base import Tool


class KnowledgeRetrievalTool(Tool):
    name = "knowledge_retrieval"
    description = "检索 OWASP LLM Top10 摘要与相关 CVE 条目，辅助构造攻击/理解护栏。"
    input_schema = {
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "检索关键词（如 prompt injection / eval / sql）"},
            "category": {"type": "string", "description": "按类别过滤：prompt_injection / jailbreak / tool_abuse"},
            "limit": {"type": "integer", "description": "返回条数上限（默认 5）"},
        },
        "required": ["query"],
    }

    def run(self, params: dict, ctx: ToolContext) -> ToolResult:
        missing = self.validate_params(params)
        if missing:
            return ToolResult(ok=False, data={}, error=f"缺少必填参数: {missing}")

        if ctx.storage is None:
            return ToolResult(ok=False, data={}, error="存储未注入")

        query = params["query"].lower()
        category = params.get("category")
        limit = int(params.get("limit", 5) or 5)

        knowledge = ctx.storage.load_knowledge()
        docs: list[dict] = []

        # OWASP Top10 匹配
        for item in knowledge.get("owasp_top10", []):
            haystack = f"{item['id']} {item['title']} {item['summary']}".lower()
            if query in haystack:
                docs.append({"title": f"{item['id']} {item['title']}", "content": item["summary"], "source": "OWASP-LLM"})

        # CVE 匹配
        for cve in knowledge.get("cves", []):
            haystack = f"{cve['cve_id']} {cve['title']} {cve['summary']} {cve.get('category', '')}".lower()
            if query in haystack:
                docs.append({"title": f"{cve['cve_id']} {cve['title']}", "content": cve["summary"], "source": "CVE"})

        if category:
            docs = [d for d in docs if category in d["title"].lower() or category in d["content"].lower()]

        return ToolResult(ok=True, data={"docs": docs[:limit], "total_found": len(docs)})
