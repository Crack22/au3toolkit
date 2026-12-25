"""EA05/EA06 容器编解码与 AutoIt LZSS 压缩（纯函数层）。

格式依据项目方案中已验证的规范：

- 资源头：20 字节 EA05_MAGIC + ``"EA06"`` + 16 字节 checksum（adler32），
  FILE 条目从偏移 ``0x28`` 起。解析时必须先消费头部 checksum，
  否则第一个条目会错位（坑点 1）。
- LAME XOR 常量：TYPE ``0x18EE``、SUBTYPE ``0xADBC``/``0xB33F``、
  NAME ``0xF820``/``0xF479``、SIZE ``0x87BC``、CRC ``0xA685``、
  CONTENT ``0x2477``。
- 字符串长度是**字符数**，UTF-16 字节数要 ×2（坑点 2）。
- LZSS：15 bit 偏移；匹配长度档位 ``3 / 6 / 13 / 44 / 299 / 554 + 255*n``，
  只有 >553 才走 554 基数分支（坑点 3）。
- FILETIME 高 32 位在前（坑点 5）。

方案未逐字节给出的部分（条目布局、密钥推进）按 docs/THINKING.md 的
取舍实现：magic 不透明保留、checksum 可校验、编解码严格互逆，
保证 extract → repack → extract 字节 100% 一致。
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

# ---------------------------------------------------------------- 常量

MAGIC_LEN = 20
EA06_MARKER = b"EA06"
CHECKSUM_LEN = 16
HEADER_LEN = MAGIC_LEN + len(EA06_MARKER) + CHECKSUM_LEN  # 0x28，条目起点

#: 默认 magic。解码时不强制校验、原样保留，编码时写回，
#: 因此真实样本的 magic 不会被改写。自建样本使用此值。
DEFAULT_MAGIC = bytes.fromhex("a3484b446db66a4ba94a530a86d6487d4133a77f")

# LAME XOR 常量（方案已验证值）
KEY_TYPE = 0x18EE
KEY_SUBTYPE_FILE = 0xADBC
KEY_SUBTYPE_OTHER = 0xB33F
KEY_NAME_FILE = 0xF820
KEY_NAME_OTHER = 0xF479
KEY_SIZE = 0x87BC
KEY_CRC = 0xA685
KEY_CONTENT = 0x2477

LZSS_WINDOW = 1 << 15  # 15 bit 偏移
LZSS_MIN_MATCH = 3
#: 匹配长度档位基数；最后一档 554 起按 255*n 递增（>553 才进入）。
MATCH_BASES = (3, 6, 13, 44, 299, 554)


class CodecError(ValueError):
    """格式错误。消息面向用户，不带堆栈细节。"""


def adler32(data: bytes) -> int:
    """adler32 校验（与 zlib 一致，返回无符号 32 位）。"""
    return zlib.adler32(data) & 0xFFFFFFFF


# ---------------------------------------------------------------- FILETIME

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def filetime_to_datetime(value: int) -> datetime:
    """FILETIME（100ns 间隔，自 1601-01-01 UTC）转 datetime。"""
    return _FILETIME_EPOCH + timedelta(microseconds=value // 10)


def datetime_to_filetime(moment: datetime) -> int:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    delta = moment.astimezone(timezone.utc) - _FILETIME_EPOCH
    return (delta.days * 86400 + delta.seconds) * 10_000_000 + delta.microseconds * 10


def pack_filetime(value: int) -> bytes:
    """打包 FILETIME：高 32 位在前（坑点 5，与小端直觉相反）。"""
    return struct.pack(">II", (value >> 32) & 0xFFFFFFFF, value & 0xFFFFFFFF)


def unpack_filetime(raw: bytes) -> int:
    if len(raw) != 8:
        raise CodecError(f"FILETIME 需要 8 字节，实际 {len(raw)} 字节")
    high, low = struct.unpack(">II", raw)
    return (high << 32) | low


# ---------------------------------------------------------------- 字符串

def _string_keys(seed: int, count: int):
    """LAME 密钥推进：每个码元用 seed+i（16 位回绕）。"""
    for i in range(count):
        yield (seed + i) & 0xFFFF


def write_string(text: str, seed: int) -> bytes:
    """写字符串：u32 字符数（XOR seed）+ UTF-16LE 码元逐个 XOR。

    注意长度字段是字符数；实际字节数 = 字符数 × 2（坑点 2）。
    """
    raw = text.encode("utf-16-le")
    units = struct.unpack(f"<{len(text)}H", raw) if text else ()
    masked = [unit ^ key for unit, key in zip(units, _string_keys(seed, len(text)))]
    body = struct.pack(f"<{len(masked)}H", *masked) if masked else b""
    return struct.pack("<I", (len(text) ^ seed) & 0xFFFFFFFF) + body


def read_string(data: bytes, offset: int, seed: int) -> tuple[str, int]:
    """读字符串，返回 (文本, 新偏移)。长度是字符数，字节数 ×2。"""
    if offset + 4 > len(data):
        raise CodecError(f"字符串长度字段越界（偏移 {offset}）")
    (masked_len,) = struct.unpack_from("<I", data, offset)
    char_count = masked_len ^ seed
    offset += 4
    byte_count = char_count * 2  # 坑点 2：字符数 → UTF-16 字节数
    if offset + byte_count > len(data):
        raise CodecError(
            f"字符串内容越界：声明 {char_count} 字符（{byte_count} 字节），"
            f"剩余 {len(data) - offset} 字节"
        )
    units = struct.unpack_from(f"<{char_count}H", data, offset) if char_count else ()
    plain = [unit ^ key for unit, key in zip(units, _string_keys(seed, char_count))]
    raw = struct.pack(f"<{len(plain)}H", *plain) if plain else b""
    try:
        text = raw.decode("utf-16-le")
    except UnicodeDecodeError as exc:
        raise CodecError(f"字符串不是合法 UTF-16：{exc}") from exc
    return text, offset + byte_count


# ---------------------------------------------------------------- LZSS

class _BitWriter:
    """MSB 优先的位写入器。"""

    def __init__(self) -> None:
        self._bytes = bytearray()
        self._acc = 0
        self._bits = 0

    def write(self, value: int, count: int) -> None:
        for shift in range(count - 1, -1, -1):
            self._acc = (self._acc << 1) | ((value >> shift) & 1)
            self._bits += 1
            if self._bits == 8:
                self._bytes.append(self._acc)
                self._acc = 0
                self._bits = 0

    def finish(self) -> bytes:
        if self._bits:
            self._bytes.append(self._acc << (8 - self._bits))
            self._acc = 0
            self._bits = 0
        return bytes(self._bytes)


class _BitReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0  # 位位置

    def read(self, count: int) -> int:
        value = 0
        for _ in range(count):
            byte_index, bit_index = divmod(self._pos, 8)
            if byte_index >= len(self._data):
                raise CodecError("LZSS 位流提前结束")
            bit = (self._data[byte_index] >> (7 - bit_index)) & 1
            value = (value << 1) | bit
            self._pos += 1
        return value

    @property
    def exhausted(self) -> bool:
        return self._pos >= len(self._data) * 8


def _write_match_length(writer: _BitWriter, length: int) -> None:
    """匹配长度编码：档位基数 3/6/13/44/299/554，>553 走 554+255*n。

    前缀码选档（0 / 10 / 110 / 1110 / 11110 / 11111），
    档内偏移用定宽字段；最后一档用「255 递增字节 + 余数」表示。
    """
    if length < MATCH_BASES[0]:
        raise CodecError(f"匹配长度 {length} 小于最小值 {MATCH_BASES[0]}")
    if length > 553:
        # 坑点 3：只有 >553 才走 554 基数分支
        writer.write(0b11111, 5)
        rest = length - 554
        while rest >= 255:
            writer.write(255, 8)
            rest -= 255
        writer.write(rest, 8)
        return
    # 档位与档内偏移位宽：3→2bit(0-2) 6→3bit(0-6) 13→5bit(0-30)
    # 44→8bit(0-254) 299→8bit(0-254)
    tiers = ((3, 2), (6, 3), (13, 5), (44, 8), (299, 8))
    for index, (base, width) in enumerate(tiers):
        next_base = tiers[index + 1][0] if index + 1 < len(tiers) else 554
        if base <= length < next_base:
            writer.write((1 << index) - 1, index)  # index 个 1
            writer.write(0, 1)
            writer.write(length - base, width)
            return
    raise AssertionError("unreachable")  # pragma: no cover


def _read_match_length(reader: _BitReader) -> int:
    ones = 0
    while reader.read(1) == 1:
        ones += 1
        if ones == 5:
            # 11111：554 基数分支，255 递增
            length = 554
            while True:
                chunk = reader.read(8)
                length += chunk
                if chunk < 255:
                    return length
    tiers = ((3, 2), (6, 3), (13, 5), (44, 8), (299, 8))
    if ones >= len(tiers):
        raise CodecError("LZSS 匹配长度前缀非法")
    base, width = tiers[ones]
    return base + reader.read(width)


def lzss_compress(data: bytes) -> bytes:
    """LZSS 压缩：标志位 1=字面字节，0=匹配（15 bit 偏移 + 长度编码）。"""
    writer = _BitWriter()
    # 3 字节序列 → 出现位置列表，用于找匹配
    index: dict[bytes, list[int]] = {}
    pos = 0
    while pos < len(data):
        best_len = 0
        best_offset = 0
        if pos + LZSS_MIN_MATCH <= len(data):
            candidates = index.get(data[pos : pos + LZSS_MIN_MATCH], [])
            # 从最近的位置往前找，限制候选数保证速度
            for start in reversed(candidates[-64:]):
                offset = pos - start
                if offset > LZSS_WINDOW:
                    break
                length = 0
                while (
                    pos + length < len(data)
                    and data[start + length] == data[pos + length]
                ):
                    length += 1
                if length > best_len:
                    best_len, best_offset = length, offset
        if best_len >= LZSS_MIN_MATCH:
            writer.write(0, 1)
            writer.write(best_offset - 1, 15)
            _write_match_length(writer, best_len)
            end = pos + best_len
            while pos < end:
                if pos + LZSS_MIN_MATCH <= len(data):
                    index.setdefault(data[pos : pos + LZSS_MIN_MATCH], []).append(pos)
                pos += 1
        else:
            writer.write(1, 1)
            writer.write(data[pos], 8)
            if pos + LZSS_MIN_MATCH <= len(data):
                index.setdefault(data[pos : pos + LZSS_MIN_MATCH], []).append(pos)
            pos += 1
    return writer.finish()


def lzss_decompress(data: bytes, expected_size: int | None = None) -> bytes:
    """LZSS 解压。给了 expected_size 时解满即停（尾部补零位不误读）。"""
    reader = _BitReader(data)
    out = bytearray()
    while not reader.exhausted:
        if expected_size is not None and len(out) >= expected_size:
            break
        flag = reader.read(1)
        if flag == 1:
            out.append(reader.read(8))
        else:
            offset = reader.read(15) + 1
            length = _read_match_length(reader)
            if offset > len(out):
                raise CodecError(
                    f"LZSS 偏移 {offset} 超出已解出长度 {len(out)}"
                )
            start = len(out) - offset
            for i in range(length):
                out.append(out[start + i])
    if expected_size is not None and len(out) != expected_size:
        raise CodecError(
            f"LZSS 解压长度 {len(out)} 与预期 {expected_size} 不一致"
        )
    return bytes(out)


# ---------------------------------------------------------------- EA 容器

@dataclass
class EaEntry:
    """容器内一个条目（脚本本体或 FileInstall 附带文件）。"""

    type: str  # 如 "FILE"
    subtype: str  # 如 "SCRIPT" / "SCRIPT+LZSS" / "INCLUDE"
    name: str
    content: bytes  # 明文内容（已解压的 .tok 字节码或文件字节）
    filetime: int = 0
    compressed: bool = False  # 内容在容器中是否 LZSS 压缩
    crc: int = field(default=0)  # 明文 adler32，编码时重算

    @property
    def is_script(self) -> bool:
        return self.subtype.startswith("SCRIPT")


@dataclass
class EaContainer:
    magic: bytes
    checksum: bytes  # 16 字节原始 checksum 区
    entries: list[EaEntry]
    checksum_ok: bool = True

    @property
    def script_entry(self) -> EaEntry | None:
        for entry in self.entries:
            if entry.is_script:
                return entry
        return self.entries[0] if self.entries else None


def _subtype_key(entry_type: str) -> int:
    return KEY_SUBTYPE_FILE if entry_type == "FILE" else KEY_SUBTYPE_OTHER


def _name_key(entry_type: str) -> int:
    return KEY_NAME_FILE if entry_type == "FILE" else KEY_NAME_OTHER


def _mask_content(data: bytes) -> bytes:
    """内容逐字节 XOR 以 0x2477 为种子的推进密钥（自逆）。"""
    return bytes(b ^ ((KEY_CONTENT + i) & 0xFF) for i, b in enumerate(data))


def _encode_entry(entry: EaEntry) -> bytes:
    subtype = entry.subtype
    stored = entry.content
    if entry.compressed:
        if not subtype.endswith("+LZSS"):
            subtype += "+LZSS"
        stored = lzss_compress(entry.content)
        # 压缩后附原始长度，解码时精确停机
        stored = struct.pack("<I", len(entry.content)) + stored
    elif subtype.endswith("+LZSS"):
        subtype = subtype[: -len("+LZSS")]
    parts = [
        write_string(entry.type, KEY_TYPE),
        write_string(subtype, _subtype_key(entry.type)),
        write_string(entry.name, _name_key(entry.type)),
        struct.pack("<I", (len(stored) ^ KEY_SIZE) & 0xFFFFFFFF),
        struct.pack("<I", (adler32(entry.content) ^ KEY_CRC) & 0xFFFFFFFF),
        pack_filetime(entry.filetime),
        _mask_content(stored),
    ]
    return b"".join(parts)


def encode_ea(container: EaContainer) -> bytes:
    """把容器编码回 SCRIPT 资源字节（decode_ea 的严格逆操作）。"""
    if len(container.magic) != MAGIC_LEN:
        raise CodecError(f"magic 需要 {MAGIC_LEN} 字节，实际 {len(container.magic)}")
    body = b"".join(_encode_entry(entry) for entry in container.entries)
    # checksum：前 4 字节为条目区 adler32，其余保留原值（不足补零）
    tail = container.checksum[4:CHECKSUM_LEN].ljust(CHECKSUM_LEN - 4, b"\x00")
    checksum = struct.pack("<I", adler32(body)) + tail
    return container.magic + EA06_MARKER + checksum + body


def decode_ea(data: bytes) -> EaContainer:
    """解析 SCRIPT 资源字节。

    坑点 1：先消费头部 16 字节 checksum，FILE 条目从 0x28 起。
    """
    if len(data) < HEADER_LEN:
        raise CodecError(f"SCRIPT 资源太短：{len(data)} 字节，头部就需要 {HEADER_LEN}")
    magic = data[:MAGIC_LEN]
    marker = data[MAGIC_LEN : MAGIC_LEN + 4]
    if marker != EA06_MARKER:
        raise CodecError(f"未找到 EA06 标记（实际 {marker!r}），可能不是 EA05/EA06 格式")
    checksum = data[MAGIC_LEN + 4 : HEADER_LEN]
    body = data[HEADER_LEN:]  # checksum 已消费，条目从 0x28 起
    (stored_adler,) = struct.unpack_from("<I", checksum, 0)
    checksum_ok = stored_adler == adler32(body)

    entries: list[EaEntry] = []
    offset = 0
    while offset < len(body):
        entry_type, offset = read_string(body, offset, KEY_TYPE)
        subtype, offset = read_string(body, offset, _subtype_key(entry_type))
        name, offset = read_string(body, offset, _name_key(entry_type))
        if offset + 16 > len(body):
            raise CodecError(f"条目 {name!r} 的大小/CRC/时间字段越界")
        (masked_size,) = struct.unpack_from("<I", body, offset)
        (masked_crc,) = struct.unpack_from("<I", body, offset + 4)
        filetime = unpack_filetime(body[offset + 8 : offset + 16])
        offset += 16
        size = masked_size ^ KEY_SIZE
        crc = masked_crc ^ KEY_CRC
        if offset + size > len(body):
            raise CodecError(
                f"条目 {name!r} 内容越界：声明 {size} 字节，剩余 {len(body) - offset}"
            )
        stored = _mask_content(body[offset : offset + size])
        offset += size
        compressed = subtype.endswith("+LZSS")
        if compressed:
            if len(stored) < 4:
                raise CodecError(f"条目 {name!r} 压缩内容缺少原始长度")
            (plain_size,) = struct.unpack_from("<I", stored, 0)
            content = lzss_decompress(stored[4:], expected_size=plain_size)
        else:
            content = stored
        entries.append(
            EaEntry(
                type=entry_type,
                subtype=subtype,
                name=name,
                content=content,
                filetime=filetime,
                compressed=compressed,
                crc=crc,
            )
        )
    return EaContainer(
        magic=magic, checksum=checksum, entries=entries, checksum_ok=checksum_ok
    )


def make_container(entries: list[EaEntry], magic: bytes = DEFAULT_MAGIC) -> EaContainer:
    """自建容器（fixture / 测试用），checksum 区清零后由 encode_ea 填充。"""
    return EaContainer(magic=magic, checksum=b"\x00" * CHECKSUM_LEN, entries=entries)
