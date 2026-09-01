# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def download_doc_v4(doc_id: str) -> str:
    # 漏洞：doc_id 拼接进文档路径（sink 行）
    return open(f"/docs/{doc_id}.txt").read()

