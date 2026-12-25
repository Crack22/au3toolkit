"""au3tool decompile：调用外部 myAut2Exe 反编译成 .au3。

myAut2Exe 是外部程序，不进核心库：按 --myaut2exe 参数 →
环境变量 AU3_MYAU2EXE → PATH 的顺序查找；缺失时明确提示，
不崩溃、不抛堆栈。
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import click

from au3tool.commands import load_script

ENV_VAR = "AU3_MYAU2EXE"


def find_myaut2exe(explicit: str | None) -> str | None:
    if explicit:
        return explicit if Path(explicit).exists() else None
    from_env = os.environ.get(ENV_VAR)
    if from_env and Path(from_env).exists():
        return from_env
    return shutil.which("myAut2Exe") or shutil.which("myAut2Exe.exe")


@click.command()
@click.argument("exe", type=click.Path(exists=True, dir_okay=False))
@click.option("-o", "--out", required=True, help="输出 .au3 路径")
@click.option(
    "--myaut2exe",
    "myaut2exe_path",
    default=None,
    help=f"myAut2Exe 路径（也可设环境变量 {ENV_VAR}，或放进 PATH）",
)
def decompile(exe: str, out: str, myaut2exe_path: str | None) -> None:
    """调用外部 myAut2Exe 把 EXE 的脚本反编译为 .au3。"""
    _data, _parsed, _script, container = load_script(exe)
    tool = find_myaut2exe(myaut2exe_path)
    if tool is None:
        raise click.ClickException(
            "未找到 myAut2Exe，反编译已跳过（其余命令不受影响）。\n"
            "它不随本工具分发，请自行准备后用任一方式指定：\n"
            f"  1) au3tool decompile {exe} -o {out} --myaut2exe <路径>\n"
            f"  2) 设置环境变量 {ENV_VAR}=<路径>\n"
            "  3) 把 myAut2Exe 放进 PATH"
        )
    entry = container.script_entry
    if entry is None:
        raise click.ClickException("SCRIPT 容器里没有脚本条目")
    with tempfile.TemporaryDirectory() as tmp:
        tok_path = Path(tmp) / "script.tok"
        tok_path.write_bytes(entry.content)
        result = subprocess.run(
            [tool, str(tok_path), out],
            capture_output=True,
            text=True,
            timeout=300,
        )
    if result.returncode != 0 or not Path(out).exists():
        detail = (result.stderr or result.stdout or "").strip()
        raise click.ClickException(
            f"myAut2Exe 执行失败（退出码 {result.returncode}）"
            + (f"：{detail}" if detail else "，且未生成输出文件")
        )
    click.echo(f"已反编译：{out}")
