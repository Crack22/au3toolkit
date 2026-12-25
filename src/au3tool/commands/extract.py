"""au3tool extract：导出 SCRIPT 原始字节、元数据 JSON 与 .tok。"""

from __future__ import annotations

import json
import re
from pathlib import Path

import click

from au3tool import codec
from au3tool.commands import load_script


def _safe_name(name: str, fallback: str) -> str:
    cleaned = re.sub(r'[\\/:*?"<>|]', "_", name).strip()
    return cleaned or fallback


@click.command()
@click.argument("exe", type=click.Path(exists=True, dir_okay=False))
@click.option("-o", "--out", "out_dir", required=True, help="输出目录")
def extract(exe: str, out_dir: str) -> None:
    """从 EXE 导出 SCRIPT 原始字节、元数据 JSON 与脚本 .tok。"""
    _data, parsed, script, container = load_script(exe)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    (out / "script.bin").write_bytes(script.data)
    script_entry = container.script_entry
    if script_entry is not None:
        (out / "script.tok").write_bytes(script_entry.content)
    for index, entry in enumerate(container.entries):
        filename = _safe_name(entry.name, f"entry-{index}.bin")
        target = out / "entries" / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(entry.content)

    metadata = {
        "source": exe,
        "format": "EA05/EA06",
        "script_size": script.size,
        "checksum_ok": container.checksum_ok,
        "sections": [s.name for s in parsed.sections],
        "resources": [
            {
                "type": r.type_id,
                "name": r.name_id,
                "lang": r.lang_id,
                "size": r.size,
            }
            for r in parsed.resources
        ],
        "entries": [
            {
                "type": e.type,
                "subtype": e.subtype,
                "name": e.name,
                "content_size": len(e.content),
                "compressed": e.compressed,
                "crc_adler32": f"0x{codec.adler32(e.content):08X}",
                "filetime": e.filetime,
                "compiled_at": (
                    codec.filetime_to_datetime(e.filetime).isoformat()
                    if e.filetime
                    else None
                ),
            }
            for e in container.entries
        ],
    }
    (out / "metadata.json").write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    click.echo(f"已导出到 {out}：script.bin（{script.size} 字节）、"
               f"script.tok、metadata.json、entries/（{len(container.entries)} 个条目）")
