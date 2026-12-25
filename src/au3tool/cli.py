"""au3tool 命令行入口（click）。"""

from __future__ import annotations

import sys

import click

# Windows 控制台默认 cp1252，中文输出会抛 UnicodeEncodeError
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

from au3tool import __version__
from au3tool.commands.decompile import decompile
from au3tool.commands.extract import extract
from au3tool.commands.info import info
from au3tool.commands.replace import replace
from au3tool.commands.verify import verify


@click.group()
@click.version_option(__version__, prog_name="au3tool")
def main() -> None:
    """Au3Toolkit：AutoIt v3 编译脚本提取 / 反编译 / 重打包。

    仅用于自有或已授权脚本。
    """


main.add_command(info)
main.add_command(extract)
main.add_command(decompile)
main.add_command(replace)
main.add_command(verify)

if __name__ == "__main__":
    main()
