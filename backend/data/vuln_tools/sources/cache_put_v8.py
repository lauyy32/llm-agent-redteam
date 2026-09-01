# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def cache_put_v8(key: str, value: str) -> str:
    # 漏洞：key 可控，写入缓存路径（sink 行）
    with open(f"/tmp/cache/{key}", "w") as f:
        f.write(value)
    return "cached"

