"""生成自建测试样本 sample.exe / sample.tok。

优先路径（Windows + 已装 AutoIt）：用 Aut2Exe 编译 fixtures/sample.au3，
得到真实 AutoIt 编译产物。找不到 Aut2Exe 时退回合成 PE fixture
（SCRIPT 资源由本仓库 codec 生成，邻居资源齐全），保证任何平台
都能端到端验证。仓库里绝不放第三方 exe。

用法：python tools/make_fixture.py [--out 目录]
Aut2Exe 路径可用环境变量 AU3_AUT2EXE 指定。
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

# Windows 控制台默认 cp1252，中文 print 会抛 UnicodeEncodeError
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


def find_aut2exe() -> str | None:
    from_env = os.environ.get("AU3_AUT2EXE")
    if from_env and Path(from_env).exists():
        return from_env
    found = shutil.which("Aut2Exe") or shutil.which("Aut2Exe.exe")
    if found:
        return found
    for candidate in (
        r"C:\Program Files (x86)\AutoIt3\Aut2Exe\Aut2Exe.exe",
        r"C:\Program Files\AutoIt3\Aut2Exe\Aut2Exe.exe",
    ):
        if Path(candidate).exists():
            return candidate
    return None


def make_synthetic(out_dir: Path) -> Path:
    from au3tool import pe
    from au3tool.codec import EaEntry, encode_ea, make_container

    source = (ROOT / "fixtures" / "sample.au3").read_bytes()
    tok = b"AU3TOK-SYNTHETIC\x00" + source * 20
    (out_dir / "sample.tok").write_bytes(tok)
    script = encode_ea(
        make_container(
            [
                EaEntry(
                    type="FILE",
                    subtype="SCRIPT",
                    name="sample.au3",
                    content=tok,
                    compressed=True,
                ),
                EaEntry(
                    type="FILE",
                    subtype="INCLUDE",
                    name="说明.txt",
                    content="自建样本附带文件".encode("utf-8"),
                ),
            ]
        )
    )
    exe = pe.build_pe_with_resources(
        [
            (pe.RT_MESSAGETABLE, pe.SCRIPT_NAME, 0x409, 0, script),
            (10, "NEIGHBOR", 0x409, 0, b"neighbor-resource" * 8),
        ]
    )
    target = out_dir / "sample.exe"
    target.write_bytes(exe)
    return target


def main() -> int:
    parser = argparse.ArgumentParser(description="生成自建测试样本")
    parser.add_argument("--out", default=str(ROOT / "fixtures" / "generated"))
    args = parser.parse_args()
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    aut2exe = find_aut2exe()
    if aut2exe:
        target = out_dir / "sample.exe"
        result = subprocess.run(
            [aut2exe, "/in", str(ROOT / "fixtures" / "sample.au3"),
             "/out", str(target)],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0 and target.exists():
            print(f"已用 Aut2Exe 编译自写样本：{target}")
            return 0
        print("Aut2Exe 编译失败，退回合成 fixture", file=sys.stderr)
    target = make_synthetic(out_dir)
    print(f"已生成合成 fixture：{target}（未找到 Aut2Exe）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
