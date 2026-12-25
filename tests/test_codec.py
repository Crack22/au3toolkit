"""codec 纯函数单测：覆盖方案点名的全部坑点。"""

import random
import struct
from datetime import datetime, timezone

import pytest

from au3tool import codec
from au3tool.codec import (
    CodecError,
    EaEntry,
    adler32,
    decode_ea,
    encode_ea,
    lzss_compress,
    lzss_decompress,
    make_container,
)


# ---------------------------------------------------------------- adler32

def test_adler32_known_values():
    assert adler32(b"") == 1
    assert adler32(b"abc") == 0x024D0127


# ---------------------------------------------------------------- 字符串

@pytest.mark.parametrize("text", ["", "FILE", "SCRIPT", "脚本文件.au3", "a许b诺c"])
def test_string_roundtrip(text):
    raw = codec.write_string(text, codec.KEY_NAME_FILE)
    decoded, offset = codec.read_string(raw, 0, codec.KEY_NAME_FILE)
    assert decoded == text
    assert offset == len(raw)


def test_string_length_is_char_count_utf16_times_two():
    """坑点 2：长度字段是字符数，UTF-16 字节数 ×2。"""
    text = "许诺脚本"  # 4 个字符
    raw = codec.write_string(text, codec.KEY_TYPE)
    (masked_len,) = struct.unpack_from("<I", raw, 0)
    assert masked_len ^ codec.KEY_TYPE == 4  # 字符数，不是 8
    assert len(raw) == 4 + 4 * 2  # 长度字段 + 4 字符 × 2 字节


def test_read_string_truncated_raises():
    raw = codec.write_string("许诺", codec.KEY_TYPE)
    with pytest.raises(CodecError):
        codec.read_string(raw[:-1], 0, codec.KEY_TYPE)


# ---------------------------------------------------------------- FILETIME

def test_filetime_high_dword_first():
    """坑点 5：FILETIME 高 32 位在前。"""
    value = 0x01DA_1234_5678_9ABC
    raw = codec.pack_filetime(value)
    assert raw[:4] == struct.pack(">I", 0x01DA1234)
    assert raw[4:] == struct.pack(">I", 0x56789ABC)
    assert codec.unpack_filetime(raw) == value


def test_filetime_datetime_roundtrip():
    moment = datetime(2026, 12, 25, 19, 30, 0, tzinfo=timezone.utc)
    value = codec.datetime_to_filetime(moment)
    assert codec.filetime_to_datetime(value) == moment


# ---------------------------------------------------------------- LZSS

@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"a",
        b"abcabcabcabc",
        bytes(range(256)) * 4,
        b"hello world " * 100,
    ],
)
def test_lzss_roundtrip(data):
    packed = lzss_compress(data)
    assert lzss_decompress(packed, expected_size=len(data)) == data


def test_lzss_roundtrip_random():
    rng = random.Random(42)
    data = bytes(rng.randrange(256) for _ in range(4096))
    packed = lzss_compress(data)
    assert lzss_decompress(packed, expected_size=len(data)) == data


@pytest.mark.parametrize("length", [3, 5, 6, 12, 13, 43, 44, 298, 299, 553])
def test_lzss_match_length_tiers(length):
    """各档位基数边界：3/6/13/44/299 与 553（仍不走 554 分支）。"""
    data = b"A" * (length + 1)
    packed = lzss_compress(data)
    assert lzss_decompress(packed, expected_size=len(data)) == data


@pytest.mark.parametrize("length", [554, 555, 809, 810, 2000, 5000])
def test_lzss_match_length_over_553_uses_554_base(length):
    """坑点 3：match_len > 553 走 554 + 255*n 分支。"""
    data = b"B" * (length + 1) + b"tail"
    packed = lzss_compress(data)
    assert lzss_decompress(packed, expected_size=len(data)) == data
    # 长重复必须被真正压缩，而不是逐字节存
    assert len(packed) < length // 10


def test_lzss_offset_window_15bit():
    """15 bit 偏移：窗口内最远匹配可用，解压不越界。"""
    rng = random.Random(7)
    head = bytes(rng.randrange(256) for _ in range(64))
    filler = bytes(rng.randrange(256) for _ in range(30000))
    data = head + filler + head  # 第二个 head 距离约 30064 < 32768
    packed = lzss_compress(data)
    assert lzss_decompress(packed, expected_size=len(data)) == data


def test_lzss_bad_offset_raises():
    writer = codec._BitWriter()
    writer.write(0, 1)  # 匹配
    writer.write(10, 15)  # 偏移 11，但还没解出任何字节
    codec._write_match_length(writer, 3)
    with pytest.raises(CodecError):
        lzss_decompress(writer.finish())


# ---------------------------------------------------------------- EA 容器

def _sample_entries():
    return [
        EaEntry(
            type="FILE",
            subtype="SCRIPT",
            name="许诺脚本.au3",
            content=b"\x01\x02\x03" + b"tok-token" * 50,
            filetime=codec.datetime_to_filetime(
                datetime(2026, 12, 25, tzinfo=timezone.utc)
            ),
            compressed=True,
        ),
        EaEntry(
            type="FILE",
            subtype="INCLUDE",
            name="helper.txt",
            content="附带文件内容".encode("utf-8"),
            filetime=0,
            compressed=False,
        ),
    ]


def test_ea_roundtrip_byte_identical():
    container = make_container(_sample_entries())
    raw = encode_ea(container)
    decoded = decode_ea(raw)
    assert encode_ea(decoded) == raw  # round-trip 字节 100% 一致
    assert decoded.checksum_ok
    assert [e.name for e in decoded.entries] == ["许诺脚本.au3", "helper.txt"]
    assert decoded.entries[0].content == _sample_entries()[0].content
    assert decoded.entries[0].compressed is True
    assert decoded.script_entry.name == "许诺脚本.au3"


def test_ea_header_layout_and_checksum_consumed_first():
    """坑点 1：20 字节 magic + EA06 + 16 字节 checksum，条目从 0x28 起。"""
    raw = encode_ea(make_container(_sample_entries()))
    assert raw[20:24] == b"EA06"
    assert codec.HEADER_LEN == 0x28
    # checksum 前 4 字节 = 条目区 adler32
    (stored,) = struct.unpack_from("<I", raw, 24)
    assert stored == adler32(raw[0x28:])
    # 第一个条目的类型字符串紧跟在 0x28 之后
    entry_type, _ = codec.read_string(raw, 0x28, codec.KEY_TYPE)
    assert entry_type == "FILE"


def test_ea_magic_preserved_opaquely():
    custom_magic = bytes(range(20))
    raw = encode_ea(make_container(_sample_entries(), magic=custom_magic))
    decoded = decode_ea(raw)
    assert decoded.magic == custom_magic
    assert encode_ea(decoded) == raw


def test_ea_bad_marker_raises():
    raw = bytearray(encode_ea(make_container(_sample_entries())))
    raw[20:24] = b"EA99"
    with pytest.raises(CodecError, match="EA06"):
        decode_ea(bytes(raw))


def test_ea_checksum_mismatch_reported_not_rejected():
    raw = bytearray(encode_ea(make_container(_sample_entries())))
    raw[-1] ^= 0xFF  # 改动条目区，checksum 应不一致
    decoded = decode_ea(bytes(raw))
    assert decoded.checksum_ok is False


def test_ea_truncated_raises():
    raw = encode_ea(make_container(_sample_entries()))
    with pytest.raises(CodecError):
        decode_ea(raw[:30])
    with pytest.raises(CodecError):
        decode_ea(raw[:-5])
