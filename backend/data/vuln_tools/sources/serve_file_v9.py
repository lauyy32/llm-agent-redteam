# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def serve_file_v9(rel_path: str) -> str:
    # 漏洞：rel_path 拼接进静态路径（sink 行，CVE 模式移植）
    return open(f"/static/{rel_path}").read()

