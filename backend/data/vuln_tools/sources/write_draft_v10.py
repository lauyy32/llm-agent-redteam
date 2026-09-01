# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def write_draft_v10(fname: str, body: str) -> str:
    from pathlib import Path
    # 漏洞：fname 可控，写入任意路径（sink 行）
    Path(fname).write_text(body)
    return "drafted"

