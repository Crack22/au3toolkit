"""PE 解析与 SCRIPT 替换单测（样本全部自建）。"""

import pytest

from au3tool import codec, pe
from au3tool.codec import EaEntry, decode_ea, encode_ea, make_container

NEIGHBOR = b"NEIGHBOR-RESOURCE-DATA" * 10


def make_sample_exe(script_content=b"tok" * 100) -> bytes:
    container = make_container(
        [
            EaEntry(
                type="FILE",
                subtype="SCRIPT",
                name="sample.au3",
                content=script_content,
                compressed=True,
            )
        ]
    )
    script = encode_ea(container)
    return pe.build_pe_with_resources(
        [
            (pe.RT_MESSAGETABLE, pe.SCRIPT_NAME, 0x409, 0, script),
            (10, "NEIGHBOR", 0x409, 0, NEIGHBOR),  # SCRIPT 后紧邻的其他资源
            (6, 1, 0x409, 0, b"string-table-placeholder"),
        ]
    )


def test_parse_and_locate_script():
    exe = make_sample_exe()
    parsed = pe.parse_pe(exe)
    assert [s.name for s in parsed.sections] == [".text", ".rsrc"]
    assert len(parsed.resources) == 3
    script = parsed.script_resource()
    assert script.is_script
    container = decode_ea(script.data)
    assert container.script_entry.content == b"tok" * 100


def test_replace_shorter_in_place_neighbor_intact():
    exe = make_sample_exe()
    new_script = encode_ea(
        make_container(
            [EaEntry(type="FILE", subtype="SCRIPT", name="s.au3", content=b"new")]
        )
    )
    patched, mode = pe.replace_script_resource(exe, new_script)
    assert mode == "in-place"
    parsed = pe.parse_pe(patched)
    assert parsed.script_resource().data == new_script
    neighbor = [r for r in parsed.resources if r.name_id == "NEIGHBOR"][0]
    assert neighbor.data == NEIGHBOR


def test_replace_longer_adds_section_neighbor_intact():
    """坑点 4：变长回填不能原位覆盖，必须新增节。"""
    exe = make_sample_exe()
    big_content = bytes(range(256)) * 200  # 约 51KB，远超原脚本
    new_script = encode_ea(
        make_container(
            [
                EaEntry(
                    type="FILE",
                    subtype="SCRIPT",
                    name="big.au3",
                    content=big_content,
                    compressed=True,
                )
            ]
        )
    )
    assert len(new_script) > len(pe.parse_pe(exe).script_resource().data)
    patched, mode = pe.replace_script_resource(exe, new_script)
    assert mode == "new-section"
    parsed = pe.parse_pe(patched)
    assert [s.name for s in parsed.sections] == [".text", ".rsrc", ".au3new"]
    # 再提取字节一致（round-trip）
    assert parsed.script_resource().data == new_script
    assert decode_ea(parsed.script_resource().data).script_entry.content == big_content
    # 邻居资源完好无损
    neighbor = [r for r in parsed.resources if r.name_id == "NEIGHBOR"][0]
    assert neighbor.data == NEIGHBOR
    assert len(parsed.resources) == 3


def test_roundtrip_extract_repack_extract():
    exe = make_sample_exe(b"round-trip" * 500)
    script_bytes = pe.parse_pe(exe).script_resource().data
    repacked = encode_ea(decode_ea(script_bytes))
    assert repacked == script_bytes
    patched, _mode = pe.replace_script_resource(exe, repacked)
    assert pe.parse_pe(patched).script_resource().data == script_bytes


def test_not_pe_raises():
    with pytest.raises(pe.PeError):
        pe.parse_pe(b"not a pe file at all........")


def test_no_script_resource_raises():
    exe = pe.build_pe_with_resources([(10, "OTHER", 0x409, 0, b"data")])
    with pytest.raises(pe.PeError, match="SCRIPT"):
        pe.parse_pe(exe).script_resource()
