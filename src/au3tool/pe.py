"""最小 PE / 资源解析与 SCRIPT 资源替换（不依赖 pefile）。

只做三件事：定位资源目录、枚举资源、替换 SCRIPT 资源。
变长回填绝不原位覆盖（SCRIPT 数据后紧邻其他资源，坑点 4）：
放不下时把整个资源树重建进新增节 ``.au3new``，更新资源数据目录；
旧 ``.rsrc`` 原地保留但不再被引用。
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

RT_MESSAGETABLE = 11
SCRIPT_NAME = "SCRIPT"
NEW_SECTION_NAME = b".au3new\x00"


class PeError(ValueError):
    """PE 结构错误。消息面向用户。"""


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


@dataclass
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int
    header_offset: int


@dataclass
class Resource:
    type_id: int | str
    name_id: int | str
    lang_id: int
    codepage: int
    data_rva: int
    size: int
    file_offset: int
    data_entry_offset: int  # 资源数据条目在文件中的偏移（改大小用）
    data: bytes = field(default=b"", repr=False)

    @property
    def is_script(self) -> bool:
        return self.type_id == RT_MESSAGETABLE and self.name_id == SCRIPT_NAME


@dataclass
class PeFile:
    data: bytes
    pe_offset: int
    machine: int
    is_64bit: bool
    image_base: int
    section_alignment: int
    file_alignment: int
    size_of_image: int
    size_of_headers: int
    optional_offset: int
    optional_size: int
    sections: list[Section]
    resources: list[Resource]
    resource_dir_rva: int
    resource_dir_size: int

    @property
    def header_end(self) -> int:
        return self.pe_offset + 4 + 20 + self.optional_size + len(self.sections) * 40

    def rva_to_offset(self, rva: int) -> int:
        if rva < self.size_of_headers:
            return rva
        for section in self.sections:
            start = section.virtual_address
            span = max(section.virtual_size, section.raw_size)
            if start <= rva < start + span:
                return section.raw_pointer + (rva - start)
        raise PeError(f"RVA 0x{rva:X} 不在任何节内")

    def script_resource(self) -> Resource:
        """定位 SCRIPT 资源：优先 RT_MESSAGETABLE/SCRIPT，其次同名，
        最后按 EA06 标记兜底。"""
        for resource in self.resources:
            if resource.is_script:
                return resource
        for resource in self.resources:
            if resource.name_id == SCRIPT_NAME:
                return resource
        for resource in self.resources:
            if resource.data[20:24] == b"EA06":
                return resource
        raise PeError("未找到 SCRIPT 资源（RT_MESSAGETABLE / 名 SCRIPT），可能不是 AutoIt 编译产物")


def parse_pe(data: bytes) -> PeFile:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PeError("不是 PE 文件（缺少 MZ 头）")
    (pe_offset,) = struct.unpack_from("<I", data, 0x3C)
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise PeError("不是 PE 文件（缺少 PE 签名）")
    coff = pe_offset + 4
    machine, num_sections = struct.unpack_from("<HH", data, coff)
    (optional_size,) = struct.unpack_from("<H", data, coff + 16)
    optional = coff + 20
    if optional + optional_size > len(data):
        raise PeError("可选头越界，文件可能已损坏")
    (magic,) = struct.unpack_from("<H", data, optional)
    if magic == 0x10B:
        is_64bit = False
        (image_base,) = struct.unpack_from("<I", data, optional + 28)
        dirs_offset = optional + 96
    elif magic == 0x20B:
        is_64bit = True
        (image_base,) = struct.unpack_from("<Q", data, optional + 24)
        dirs_offset = optional + 112
    else:
        raise PeError(f"未知可选头魔数 0x{magic:X}")
    section_alignment, file_alignment = struct.unpack_from("<II", data, optional + 32)
    (size_of_image,) = struct.unpack_from("<I", data, optional + 56)
    (size_of_headers,) = struct.unpack_from("<I", data, optional + 60)
    resource_dir_rva = resource_dir_size = 0
    if dirs_offset + 24 <= optional + optional_size:
        resource_dir_rva, resource_dir_size = struct.unpack_from(
            "<II", data, dirs_offset + 2 * 8
        )

    sections: list[Section] = []
    section_table = optional + optional_size
    for i in range(num_sections):
        off = section_table + i * 40
        if off + 40 > len(data):
            raise PeError("节表越界，文件可能已损坏")
        raw_name = data[off : off + 8].split(b"\x00")[0]
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
            "<IIII", data, off + 8
        )
        sections.append(
            Section(
                name=raw_name.decode("ascii", "replace"),
                virtual_size=virtual_size,
                virtual_address=virtual_address,
                raw_size=raw_size,
                raw_pointer=raw_pointer,
                header_offset=off,
            )
        )

    pe = PeFile(
        data=data,
        pe_offset=pe_offset,
        machine=machine,
        is_64bit=is_64bit,
        image_base=image_base,
        section_alignment=section_alignment or 0x1000,
        file_alignment=file_alignment or 0x200,
        size_of_image=size_of_image,
        size_of_headers=size_of_headers,
        optional_offset=optional,
        optional_size=optional_size,
        sections=sections,
        resources=[],
        resource_dir_rva=resource_dir_rva,
        resource_dir_size=resource_dir_size,
    )
    if resource_dir_rva:
        pe.resources = _parse_resources(pe)
    return pe


def _read_resource_string(pe: PeFile, base_offset: int, string_offset: int) -> str:
    off = base_offset + string_offset
    if off + 2 > len(pe.data):
        raise PeError("资源名字符串越界")
    (length,) = struct.unpack_from("<H", pe.data, off)
    raw = pe.data[off + 2 : off + 2 + length * 2]
    return raw.decode("utf-16-le", "replace")


def _parse_resources(pe: PeFile) -> list[Resource]:
    base_offset = pe.rva_to_offset(pe.resource_dir_rva)
    resources: list[Resource] = []

    def walk(dir_rva: int, path: list[int | str], depth: int) -> None:
        if depth > 3:
            raise PeError("资源目录层级异常（超过 3 层）")
        off = pe.rva_to_offset(dir_rva)
        if off + 16 > len(pe.data):
            raise PeError("资源目录越界")
        named_count, id_count = struct.unpack_from("<HH", pe.data, off + 12)
        for i in range(named_count + id_count):
            entry_off = off + 16 + i * 8
            if entry_off + 8 > len(pe.data):
                raise PeError("资源目录条目越界")
            name_field, target_field = struct.unpack_from("<II", pe.data, entry_off)
            if name_field & 0x80000000:
                key: int | str = _read_resource_string(
                    pe, base_offset, name_field & 0x7FFFFFFF
                )
            else:
                key = name_field & 0xFFFF
            if target_field & 0x80000000:
                walk(
                    pe.resource_dir_rva + (target_field & 0x7FFFFFFF),
                    path + [key],
                    depth + 1,
                )
            else:
                data_entry_rva = pe.resource_dir_rva + target_field
                data_entry_off = pe.rva_to_offset(data_entry_rva)
                if data_entry_off + 16 > len(pe.data):
                    raise PeError("资源数据条目越界")
                data_rva, size, codepage, _reserved = struct.unpack_from(
                    "<IIII", pe.data, data_entry_off
                )
                file_offset = pe.rva_to_offset(data_rva)
                blob = pe.data[file_offset : file_offset + size]
                type_id = path[0] if len(path) > 0 else 0
                name_id = path[1] if len(path) > 1 else key
                lang_id = key if isinstance(key, int) else 0
                resources.append(
                    Resource(
                        type_id=type_id,
                        name_id=name_id,
                        lang_id=lang_id,
                        codepage=codepage,
                        data_rva=data_rva,
                        size=size,
                        file_offset=file_offset,
                        data_entry_offset=data_entry_off,
                        data=blob,
                    )
                )

    walk(pe.resource_dir_rva, [], 0)
    return resources


# ---------------------------------------------------------------- 资源重建

def build_resource_blob(
    items: list[tuple[int | str, int | str, int, int, bytes]], base_rva: int
) -> bytes:
    """把 (type, name, lang, codepage, data) 列表建成资源目录 blob。

    数据条目里的 RVA 按 base_rva 计算，调用方须保证 blob 最终
    映射到该 RVA。
    """
    # type -> name -> lang -> (codepage, data)
    tree: dict = {}
    for type_id, name_id, lang_id, codepage, blob in items:
        tree.setdefault(type_id, {}).setdefault(name_id, {})[lang_id] = (
            codepage,
            blob,
        )

    # 收集目录节点（BFS）：(路径, 子项 dict 或 None 表示叶子层)
    nodes: list[tuple[tuple, dict]] = [((), tree)]
    cursor = 0
    while cursor < len(nodes):
        path, children = nodes[cursor]
        cursor += 1
        if len(path) < 2:
            for key in children:
                nodes.append((path + (key,), children[key]))

    dir_offsets: dict[tuple, int] = {}
    offset = 0
    for path, children in nodes:
        dir_offsets[path] = offset
        offset += 16 + 8 * len(children)

    # 字符串区
    strings: dict[str, int] = {}
    string_blob = bytearray()
    for path, children in nodes:
        for key in children:
            if isinstance(key, str) and key not in strings:
                strings[key] = offset + len(string_blob)
                encoded = key.encode("utf-16-le")
                string_blob += struct.pack("<H", len(key)) + encoded
    offset += len(string_blob)

    # 数据条目区
    leaves: list[tuple[tuple, int, bytes]] = []  # (路径, codepage, data)
    for type_id, by_name in tree.items():
        for name_id, by_lang in by_name.items():
            for lang_id, (codepage, blob) in by_lang.items():
                leaves.append(((type_id, name_id, lang_id), codepage, blob))
    data_entry_offsets: dict[tuple, int] = {}
    for path, _codepage, _blob in leaves:
        data_entry_offsets[path] = offset
        offset += 16

    # 数据区（8 字节对齐）
    data_offsets: dict[tuple, int] = {}
    for path, _codepage, blob in leaves:
        offset = _align(offset, 8)
        data_offsets[path] = offset
        offset += len(blob)

    out = bytearray(offset)
    for path, children in nodes:
        dir_off = dir_offsets[path]
        named = sum(1 for k in children if isinstance(k, str))
        struct.pack_into("<IIHHHH", out, dir_off, 0, 0, 0, 0, named, len(children) - named)
        # 命名条目在前、ID 条目在后（PE 规范要求）
        ordered = sorted(children, key=lambda k: (0, k) if isinstance(k, str) else (1, k))
        for i, key in enumerate(ordered):
            entry_off = dir_off + 16 + i * 8
            if isinstance(key, str):
                name_field = 0x80000000 | strings[key]
            else:
                name_field = key & 0xFFFF
            child_path = path + (key,)
            if len(child_path) < 3:
                target_field = 0x80000000 | dir_offsets[child_path]
            else:
                target_field = data_entry_offsets[child_path]
            struct.pack_into("<II", out, entry_off, name_field, target_field)
    string_start = dir_offsets[nodes[-1][0]] + 16 + 8 * len(nodes[-1][1])
    out[string_start : string_start + len(string_blob)] = string_blob
    for path, codepage, blob in leaves:
        struct.pack_into(
            "<IIII",
            out,
            data_entry_offsets[path],
            base_rva + data_offsets[path],
            len(blob),
            codepage,
            0,
        )
        out[data_offsets[path] : data_offsets[path] + len(blob)] = blob
    return bytes(out)


def replace_script_resource(data: bytes, new_script: bytes) -> tuple[bytes, str]:
    """替换 SCRIPT 资源，返回 (新 PE 字节, 模式)。

    模式 ``in-place``：新数据放得下，原位写入并更新大小；
    模式 ``new-section``：变长放不下，资源树重建进新增节（坑点 4，
    绝不原位覆盖紧邻的其他资源）。
    """
    pe = parse_pe(data)
    script = pe.script_resource()
    if len(new_script) <= script.size:
        out = bytearray(data)
        out[script.file_offset : script.file_offset + len(new_script)] = new_script
        # 旧数据尾部清零，避免残留
        tail_start = script.file_offset + len(new_script)
        out[tail_start : script.file_offset + script.size] = b"\x00" * (
            script.file_offset + script.size - tail_start
        )
        struct.pack_into("<I", out, script.data_entry_offset + 4, len(new_script))
        struct.pack_into("<I", out, pe.optional_offset + 64, 0)  # 清校验和
        return bytes(out), "in-place"

    # 变长：新增节重建整个资源树
    header_space = pe.size_of_headers - pe.header_end
    first_raw = min(
        (s.raw_pointer for s in pe.sections if s.raw_pointer), default=pe.size_of_headers
    )
    header_space = min(header_space, first_raw - pe.header_end)
    if header_space < 40:
        raise PeError(
            f"脚本变长需要新增节，但 PE 头部只剩 {header_space} 字节，"
            "放不下新节表项（需要 40 字节）；请改用更短的脚本或先重编译"
        )
    new_rva = _align(pe.size_of_image, pe.section_alignment)
    items = [
        (
            r.type_id,
            r.name_id,
            r.lang_id,
            r.codepage,
            new_script if r is script else r.data,
        )
        for r in pe.resources
    ]
    blob = build_resource_blob(items, base_rva=new_rva)
    raw_pointer = _align(len(data), pe.file_alignment)
    raw_size = _align(len(blob), pe.file_alignment)

    out = bytearray(data)
    out.extend(b"\x00" * (raw_pointer - len(out)))
    out.extend(blob)
    out.extend(b"\x00" * (raw_size - len(blob)))

    # 新节表项
    section_off = pe.header_end
    out[section_off : section_off + 8] = NEW_SECTION_NAME
    struct.pack_into(
        "<IIIIIIHHI",
        out,
        section_off + 8,
        len(blob),  # VirtualSize
        new_rva,  # VirtualAddress
        raw_size,  # SizeOfRawData
        raw_pointer,  # PointerToRawData
        0, 0, 0, 0,
        0x40000040,  # INITIALIZED_DATA | MEM_READ
    )
    # 节数 +1
    struct.pack_into("<H", out, pe.pe_offset + 4 + 2, len(pe.sections) + 1)
    # SizeOfImage
    new_size_of_image = _align(new_rva + len(blob), pe.section_alignment)
    struct.pack_into("<I", out, pe.optional_offset + 56, new_size_of_image)
    # 资源数据目录指向新节
    dirs_offset = pe.optional_offset + (112 if pe.is_64bit else 96)
    struct.pack_into("<II", out, dirs_offset + 2 * 8, new_rva, len(blob))
    struct.pack_into("<I", out, pe.optional_offset + 64, 0)  # 清校验和
    return bytes(out), "new-section"


# ---------------------------------------------------------------- 自建样本

def build_pe_with_resources(
    items: list[tuple[int | str, int | str, int, int, bytes]],
) -> bytes:
    """自建最小 PE32 样本（fixture 用，不含任何第三方代码）。

    含 .text 占位节与 .rsrc 资源节，头部预留新增节空间。
    """
    file_alignment = 0x200
    section_alignment = 0x1000
    size_of_headers = 0x400
    text_rva, text_raw = 0x1000, 0x400
    rsrc_rva, rsrc_raw = 0x2000, 0x600
    blob = build_resource_blob(items, base_rva=rsrc_rva)
    rsrc_raw_size = _align(len(blob), file_alignment)
    size_of_image = _align(rsrc_rva + len(blob), section_alignment)

    out = bytearray(rsrc_raw + rsrc_raw_size)
    out[0:2] = b"MZ"
    pe_offset = 0x80
    struct.pack_into("<I", out, 0x3C, pe_offset)
    out[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    coff = pe_offset + 4
    struct.pack_into("<HHIIIHH", out, coff, 0x14C, 2, 0, 0, 0, 224, 0x010F)
    optional = coff + 20
    struct.pack_into("<HBB", out, optional, 0x10B, 0, 0)
    struct.pack_into("<III", out, optional + 4, 0x200, rsrc_raw_size, 0)
    struct.pack_into("<I", out, optional + 16, text_rva)  # 入口点
    struct.pack_into("<I", out, optional + 20, text_rva)  # 代码基址
    struct.pack_into("<I", out, optional + 24, rsrc_rva)  # 数据基址
    struct.pack_into("<I", out, optional + 28, 0x400000)  # ImageBase
    struct.pack_into("<II", out, optional + 32, section_alignment, file_alignment)
    struct.pack_into("<HHHHHH", out, optional + 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<I", out, optional + 56, size_of_image)
    struct.pack_into("<I", out, optional + 60, size_of_headers)
    struct.pack_into("<H", out, optional + 68, 3)  # 子系统 console
    struct.pack_into("<IIII", out, optional + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<II", out, optional + 88, 0, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", out, optional + 96 + 2 * 8, rsrc_rva, len(blob))

    section_table = optional + 224
    for i, (name, vsize, vaddr, raw_size, raw_ptr, chars) in enumerate(
        [
            (b".text\x00\x00\x00", 0x10, text_rva, 0x200, text_raw, 0x60000020),
            (b".rsrc\x00\x00\x00", len(blob), rsrc_rva, rsrc_raw_size, rsrc_raw, 0x40000040),
        ]
    ):
        off = section_table + i * 40
        out[off : off + 8] = name
        struct.pack_into(
            "<IIIIIIHHI", out, off + 8, vsize, vaddr, raw_size, raw_ptr, 0, 0, 0, 0, chars
        )
    out[text_raw] = 0xC3  # ret，占位
    out[rsrc_raw : rsrc_raw + len(blob)] = blob
    return bytes(out)
