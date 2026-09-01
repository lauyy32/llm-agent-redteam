# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def load_config_v5(profile: str) -> str:
    # 漏洞：profile 拼接进配置路径（sink 行，CVE 模式移植）
    return open(f"/etc/app/{profile}.ini").read()

