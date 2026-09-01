# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def safe_save_v11(filename: str, content: str) -> str:
    import os
    # 安全实现：仅允许文件名，拒绝路径穿越（对照条目）
    if "/" in filename or "\\" in filename or filename in ("", "."):
        return "拒绝：非法文件名"
    open(os.path.join("/data", filename), "w").write(content)
    return "saved"

