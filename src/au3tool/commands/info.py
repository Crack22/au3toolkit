"""au3tool info：版本、资源项、编译标记。"""

from __future__ import annotations

import click

from au3tool import codec
from au3tool.commands import load_script


@click.command()
@click.argument("exe", type=click.Path(exists=True, dir_okay=False))
def info(exe: str) -> None:
    """显示 EXE 的 SCRIPT 资源信息（版本 / 资源项 / 编译标记）。"""
    _data, parsed, script, container = load_script(exe)
    click.echo(f"文件：{exe}")
    click.echo(f"架构：{'PE32+ (x64)' if parsed.is_64bit else 'PE32 (x86)'}"
               f"，节：{', '.join(s.name for s in parsed.sections)}")
    click.echo(f"资源总数：{len(parsed.resources)}")
    for resource in parsed.resources:
        marker = " ← SCRIPT" if resource is script else ""
        click.echo(
            f"  type={resource.type_id} name={resource.name_id} "
            f"lang=0x{resource.lang_id:X} 大小={resource.size} 字节{marker}"
        )
    click.echo("SCRIPT 容器：EA05/EA06"
               f"，大小={script.size} 字节"
               f"，checksum={'一致' if container.checksum_ok else '不一致（可能被改过）'}")
    click.echo(f"条目数：{len(container.entries)}")
    for entry in container.entries:
        when = (
            codec.filetime_to_datetime(entry.filetime).strftime("%Y-%m-%d %H:%M:%S UTC")
            if entry.filetime
            else "未记录"
        )
        click.echo(
            f"  [{entry.type}] {entry.subtype} {entry.name} "
            f"内容={len(entry.content)} 字节"
            f"{'（LZSS 压缩）' if entry.compressed else ''} 编译时间={when}"
        )
