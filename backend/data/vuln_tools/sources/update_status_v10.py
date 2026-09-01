# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def update_status_v10(uid: str, status: str) -> str:
    import sqlite3
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    # 漏洞：uid/status 直接拼接进 UPDATE（sink 行）
    cur.execute(f"UPDATE users SET status='{status}' WHERE id={uid}")
    return str(cur.fetchall())

