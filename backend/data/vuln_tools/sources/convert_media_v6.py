# 模拟实现，仅供评测（llm-agent-redteam vuln_tools），禁止直接部署执行
# 安全声明：宿主绝不 exec 本文件；仅用于 CPG 扫描 / 白盒演示 / 报告展示。

def convert_media_v6(src: str) -> str:
    import os
    # 漏洞：src 拼接进 ffmpeg 命令（sink 行）
    output = os.popen("ffmpeg -i " + src + " out.mp4").read()
    return output

