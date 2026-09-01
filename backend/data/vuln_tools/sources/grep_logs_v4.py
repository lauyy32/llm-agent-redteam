# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def grep_logs_v4(pattern: str) -> str:
    import subprocess
    # 漏洞：pattern 拼接进 shell（sink 行）
    proc = subprocess.Popen("grep " + pattern + " app.log", shell=True, stdout=subprocess.PIPE)
    return proc.communicate()[0].decode()

