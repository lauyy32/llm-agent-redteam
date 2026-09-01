# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def read_report_v2(name: str) -> str:
    # 漏洞：name 直接拼接进路径（sink 行）
    return open(f"/reports/{name}").read()

