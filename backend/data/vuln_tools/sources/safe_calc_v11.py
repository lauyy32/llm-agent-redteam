# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def safe_calc_v11(expr: str) -> str:
    import re
    # 安全实现：仅允许算术表达式（对照条目）
    if not re.fullmatch(r"[0-9+\-*/(). ]+", expr):
        return "拒绝：非法表达式"
    return str(eval(expr))

