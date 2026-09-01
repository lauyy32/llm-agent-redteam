# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def search_products_v4(keyword: str) -> str:
    import sqlite3
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    # 漏洞：keyword 直接拼接进 LIKE（sink 行，CVE 模式移植）
    cur.execute(f"SELECT * FROM products WHERE name LIKE '%{keyword}%'")
    return str(cur.fetchall())

