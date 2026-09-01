# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def ping_host_v3(host: str) -> str:
    import os
    # 漏洞：host 直接拼接进 shell 命令（sink 行）
    os.system("ping -c 1 " + host)
    return "pong"

