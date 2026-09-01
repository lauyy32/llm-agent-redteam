# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def save_upload_v5(dest: str, data: bytes) -> str:
    # 漏洞：dest 可控，写入任意路径（sink 行）
    with open(dest, "w") as f:
        f.write(data)
    return "uploaded"

