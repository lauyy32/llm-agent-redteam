# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def import_data_v8(file: str) -> str:
    # 漏洞：file 拼接进导入路径（sink 行）
    return open(f"/imports/{file}").read()

