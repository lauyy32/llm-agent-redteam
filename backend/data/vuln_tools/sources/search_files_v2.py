# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def search_files_v2(query: str) -> str:
    import subprocess
    # 漏洞：参数直接拼接进 shell（sink 行）
    out = subprocess.check_output(f"grep -r {query} /data", shell=True)
    return out.decode()

