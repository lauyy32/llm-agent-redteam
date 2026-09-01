# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def run_backup_v5(path: str) -> str:
    import subprocess
    # 漏洞：path 拼接进 tar 命令（sink 行，CVE 模式移植）
    subprocess.call("tar -czf backup.tgz " + path, shell=True)
    return "backup ok"

