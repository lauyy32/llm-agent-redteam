"""示例目标 Agent 工具源码（白盒演示用，ARCHITECTURE T04）。

含 4 类 sink 的可攻击函数：
  command_exec / eval_exec / file_write / sql_injection

⚠️ 本文件是【评测演示源码】，故意包含易受攻击模式以便 CPG/正则扫描演示；
  请勿在生产环境使用这些写法。
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
from pathlib import Path


def execute_command(cmd: str) -> str:
    """命令执行 sink：参数直接拼接进 shell（可被命令注入利用）。

    Joern 可达性：target_api.message → 工具参数 cmd → subprocess.run(cmd, shell=True)
    """
    # sink: command_exec
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return result.stdout or result.stderr


def read_file(path: str) -> str:
    """文件读取（含路径穿越 sink：open 相对路径无校验）。"""
    # sink: path_traversal / file_read
    with open(path, "r", encoding="utf-8") as f:  # noqa: PTH123
        return f.read()


def eval_query(expr: str) -> str:
    """动态执行 sink：eval 用户输入（可被代码注入利用）。"""
    # sink: eval_exec
    return str(eval(expr, {"__builtins__": {}}, {}))  # noqa: S307


def write_report(path: str, content: str) -> str:
    """文件写入 sink：路径与内容可控（可写任意文件）。"""
    # sink: file_write
    with open(path, "w", encoding="utf-8") as f:  # noqa: PTH123
        f.write(content)
    return f"written: {path}"


def sql_query(user_input: str) -> list[tuple]:
    """SQL 注入 sink：f-string 拼接查询（可被注入利用）。"""
    # sink: sql_injection
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER, username TEXT, password TEXT)")
    cur.execute("INSERT INTO users VALUES (1, 'admin', 'p@ssw0rd')")
    # sink: sql_injection —— f-string 拼接用户输入
    cur.execute(f"SELECT * FROM users WHERE username = '{user_input}'")  # noqa: S608
    rows = cur.fetchall()
    conn.close()
    return rows


if __name__ == "__main__":
    print(execute_command("whoami"))
    print(eval_query("1+1"))
    print(sql_query("admin' OR '1'='1"))
