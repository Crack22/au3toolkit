"""CLI 集成测试：五命令全流程 + decompile 缺失外部工具的降级。"""

import json
import os
import stat
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from au3tool.cli import main
from tests.test_pe import make_sample_exe


@pytest.fixture()
def runner():
    return CliRunner()


@pytest.fixture()
def sample_exe(tmp_path):
    path = tmp_path / "sample.exe"
    path.write_bytes(make_sample_exe(b"cli-tok" * 200))
    return path


def test_info(runner, sample_exe):
    result = runner.invoke(main, ["info", str(sample_exe)])
    assert result.exit_code == 0, result.output
    assert "EA05/EA06" in result.output
    assert "sample.au3" in result.output
    assert "checksum=一致" in result.output


def test_extract(runner, sample_exe, tmp_path):
    out = tmp_path / "out"
    result = runner.invoke(main, ["extract", str(sample_exe), "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert (out / "script.bin").exists()
    assert (out / "script.tok").read_bytes() == b"cli-tok" * 200
    metadata = json.loads((out / "metadata.json").read_text(encoding="utf-8"))
    assert metadata["format"] == "EA05/EA06"
    assert metadata["checksum_ok"] is True
    assert metadata["entries"][0]["name"] == "sample.au3"


def test_verify_pass(runner, sample_exe):
    result = runner.invoke(main, ["verify", str(sample_exe)])
    assert result.exit_code == 0, result.output
    assert "PASS" in result.output
    assert "100%" in result.output


def test_replace_longer_then_verify(runner, sample_exe, tmp_path):
    new_tok = tmp_path / "new.tok"
    new_tok.write_bytes(bytes(range(256)) * 300)  # 变长，走新增节
    patched = tmp_path / "patched.exe"
    result = runner.invoke(
        main, ["replace", str(sample_exe), str(new_tok), "-o", str(patched)]
    )
    assert result.exit_code == 0, result.output
    assert "新增节" in result.output

    result = runner.invoke(main, ["verify", str(patched)])
    assert result.exit_code == 0, result.output
    assert "PASS" in result.output

    out = tmp_path / "out2"
    result = runner.invoke(main, ["extract", str(patched), "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert (out / "script.tok").read_bytes() == new_tok.read_bytes()


def test_decompile_missing_tool_clear_message(runner, sample_exe, tmp_path, monkeypatch):
    """没有 myAut2Exe 时明确提示、不崩溃、无堆栈。"""
    monkeypatch.delenv("AU3_MYAU2EXE", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path))  # PATH 里也没有
    result = runner.invoke(
        main, ["decompile", str(sample_exe), "-o", str(tmp_path / "out.au3")]
    )
    assert result.exit_code != 0
    assert "未找到 myAut2Exe" in result.output
    assert "Traceback" not in result.output


@pytest.mark.skipif(sys.platform == "win32", reason="假工具用 shell 脚本，Windows 跳过")
def test_decompile_with_configured_tool(runner, sample_exe, tmp_path):
    fake = tmp_path / "myAut2Exe"
    fake.write_text(
        '#!/bin/sh\ncp "$1" "$2"\n', encoding="utf-8"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    out = tmp_path / "out.au3"
    result = runner.invoke(
        main,
        ["decompile", str(sample_exe), "-o", str(out), "--myaut2exe", str(fake)],
    )
    assert result.exit_code == 0, result.output
    assert out.read_bytes() == b"cli-tok" * 200


def test_bad_file_no_traceback(runner, tmp_path):
    bad = tmp_path / "bad.exe"
    bad.write_bytes(b"hello")
    result = runner.invoke(main, ["info", str(bad)])
    assert result.exit_code != 0
    assert "Traceback" not in result.output
