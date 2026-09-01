# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def parse_template_v7(tpl: str) -> str:
    # 漏洞：tpl 直接 exec（sink 行）
    exec(tpl)
    return "rendered"

