"""au3tool replace：把新 .tok 重打包回 exe（变长自动新增节）。"""

from __future__ import annotations

from pathlib import Path

import click

from au3tool import codec, pe
from au3tool.commands import load_script


@click.command()
@click.argument("exe", type=click.Path(exists=True, dir_okay=False))
@click.argument("new_tok", type=click.Path(exists=True, dir_okay=False))
@click.option("-o", "--out", required=True, help="输出 exe 路径")
def replace(exe: str, new_tok: str, out: str) -> None:
    """把 NEW_TOK 的字节码重打包回 EXE，写到输出路径。

    注意：回填的是 token 字节码。改 .au3 文本后须先用 Aut2Exe
    重编译、再从新 exe 提取 .tok，不能把文本直接回填。
    """
    data, _parsed, _script, container = load_script(exe)
    entry = container.script_entry
    if entry is None:
        raise click.ClickException("SCRIPT 容器里没有脚本条目")
    entry.content = Path(new_tok).read_bytes()
    new_script = codec.encode_ea(container)
    try:
        patched, mode = pe.replace_script_resource(data, new_script)
    except pe.PeError as exc:
        raise click.ClickException(str(exc)) from exc
    Path(out).write_bytes(patched)
    mode_text = "原位写入" if mode == "in-place" else "变长，已新增节 .au3new 扩容"
    click.echo(f"已重打包：{out}（新脚本 {len(entry.content)} 字节，{mode_text}）")
