# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def list_files_v11(dir: str) -> str:
    import subprocess
    # 安全实现：参数以列表传递，shell=False，不拼接（对照条目）
    out = subprocess.run(["ls", "-la", dir], capture_output=True)
    return out.stdout.decode()

