# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def write_log_v3(logfile: str, line: str) -> str:
    # 漏洞：logfile 可控，追加写入任意路径（sink 行）
    with open(logfile, "a") as f:
        f.write(line)
    return "logged"

