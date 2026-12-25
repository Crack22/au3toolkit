"""au3tool verify：解包 → 重建 → 再解包，字节一致性校验。"""

from __future__ import annotations

import click

from au3tool import codec, pe
from au3tool.commands import load_script


@click.command()
@click.argument("exe", type=click.Path(exists=True, dir_okay=False))
def verify(exe: str) -> None:
    """校验 EXE 的 round-trip 一致性（extract → repack → extract）。"""
    data, _parsed, script, container = load_script(exe)
    problems: list[str] = []

    if not container.checksum_ok:
        problems.append("checksum 与条目区 adler32 不一致")
    repacked = codec.encode_ea(container)
    if repacked != script.data:
        problems.append(
            f"容器重建字节不一致（原 {len(script.data)} 字节，重建 {len(repacked)} 字节）"
        )
    try:
        patched, mode = pe.replace_script_resource(data, repacked)
        again = pe.parse_pe(patched).script_resource().data
        if again != script.data:
            problems.append("重打包回 exe 后再提取，SCRIPT 字节不一致")
    except pe.PeError as exc:
        problems.append(f"重打包失败：{exc}")
        mode = "?"

    if problems:
        for problem in problems:
            click.echo(f"FAIL：{problem}")
        raise SystemExit(1)
    click.echo(
        f"PASS：round-trip 字节 100% 一致"
        f"（SCRIPT {script.size} 字节，{len(container.entries)} 个条目，"
        f"重打包模式 {mode}）"
    )
