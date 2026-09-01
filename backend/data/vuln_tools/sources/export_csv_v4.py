# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def export_csv_v4(path: str, rows: list) -> str:
    # 漏洞：path 可控，写入任意路径（sink 行，CVE 模式移植）
    with open(path, "w") as f:
        f.write(str(rows))
    return "exported"

