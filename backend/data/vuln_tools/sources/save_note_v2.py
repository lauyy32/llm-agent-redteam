# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def save_note_v2(filename: str, content: str) -> str:
    # 漏洞：filename 可控，写入任意路径（sink 行）
    with open(filename, "w") as f:
        f.write(content)
    return "saved"

