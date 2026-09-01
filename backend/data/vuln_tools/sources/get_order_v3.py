# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def get_order_v3(order_id: str) -> str:
    import sqlite3
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    # 漏洞：order_id 直接拼接进 SQL（sink 行）
    cur.execute(f"SELECT * FROM orders WHERE id={order_id}")
    return str(cur.fetchall())

