"""CLI 子命令包。公共加载逻辑放这里，子命令只管自己的事。"""

from __future__ import annotations

from pathlib import Path

import click

from au3tool import codec, pe


def load_script(exe_path: str) -> tuple[bytes, pe.PeFile, pe.Resource, codec.EaContainer]:
    """读 exe 并解析 SCRIPT 资源；失败抛 ClickException（无堆栈）。"""
    try:
        data = Path(exe_path).read_bytes()
    except OSError as exc:
        raise click.ClickException(f"读不到文件 {exe_path}：{exc.strerror or exc}") from exc
    try:
        parsed = pe.parse_pe(data)
        script = parsed.script_resource()
        container = codec.decode_ea(script.data)
    except (pe.PeError, codec.CodecError) as exc:
        raise click.ClickException(str(exc)) from exc
    return data, parsed, script, container
