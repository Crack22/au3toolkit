# Au3Toolkit

AutoIt v3 编译脚本提取 / 反编译 / 重打包工具链（纯 Python CLI）。
解析编译产物里的 SCRIPT 资源（`RT_MESSAGETABLE`，名 `SCRIPT`，EA05/EA06 格式），
导出脚本字节码、调用外部 myAut2Exe 反编译成 `.au3`、把修改后的字节码
重打包回 exe（变长自动新增节扩容），并做 round-trip 一致性校验。

> **合法使用声明**：本工具仅用于处理自己编写或已获授权的 AutoIt 脚本
> （自用工具维护、已授权软件汉化、格式学习）。请勿用于未授权的第三方程序。
> 本仓库不包含任何第三方 exe，测试样本全部自建。

## 安装

**Windows 单文件 exe（免装 Python）**：到
[Releases](https://github.com/Crack22/au3toolkit/releases) 下载 `au3tool.exe`，
在命令行里直接用：`au3tool.exe info 你的程序.exe`（其余命令同下文，把 `au3tool` 换成 `au3tool.exe`）。

自己打包 exe：`pip install . pyinstaller` 后运行
`pyinstaller --onefile --console --name au3tool --paths src src/au3tool/__main__.py`，
产物在 `dist/`。仓库的 Build EXE 工作流也会在打 tag 时自动构建并附到 Release。

**Python 包**：需要 Python 3.11+。

```bash
pip install .
# 或开发模式（含测试依赖）
pip install -e ".[dev]"
```

## 用法

```bash
au3tool info <exe>                          # 版本 / 资源项 / 编译标记
au3tool extract <exe> -o out/               # 导出 script.bin、script.tok、metadata.json、entries/
au3tool decompile <exe> -o out.au3          # 调用外部 myAut2Exe 反编译
au3tool replace <exe> <new.tok> -o patched.exe   # 重打包，变长自动新增节
au3tool verify <exe>                        # 解包→重建→再解包，字节一致性校验
```

二改正道：改 `.au3` 文本 → Windows 上用 Aut2Exe 重编译 → 从新 exe
`extract` 出 `.tok` 字节码 → `replace` 回填。脚本里存的是 token 字节码，
反编译文本不能直接回填。

### decompile 与 myAut2Exe

myAut2Exe 是外部程序，不随本工具分发。按以下顺序查找，找不到会给出
明确提示并跳过（其余命令不受影响）：

1. `--myaut2exe <路径>` 参数
2. 环境变量 `AU3_MYAU2EXE`
3. PATH 中的 `myAut2Exe`

## 库 API

```python
from au3tool.codec import decode_ea, encode_ea, lzss_decompress, lzss_compress, adler32

container = decode_ea(script_bytes)     # 解析 EA05/EA06 容器
tok = container.script_entry.content    # 脚本字节码
assert encode_ea(container) == script_bytes   # round-trip 字节一致
```

`au3tool.pe` 提供最小 PE/资源解析：`parse_pe`、`replace_script_resource`
（变长自动新增节）、`build_pe_with_resources`（自建样本）。

## 格式说明

- 资源头：20 字节 EA05_MAGIC + `"EA06"` + 16 字节 checksum（adler32），
  FILE 条目从偏移 `0x28` 起。
- LAME XOR 常量：TYPE `0x18EE`、SUBTYPE `0xADBC`/`0xB33F`、
  NAME `0xF820`/`0xF479`、SIZE `0x87BC`、CRC `0xA685`、CONTENT `0x2477`。
- 压缩：AutoIt 自研 LZSS，15 bit 偏移；匹配长度档位
  `3 / 6 / 13 / 44 / 299 / 554 + 255*n`。
- FILETIME 高 32 位在前。

### 解析坑（都已写进单测）

1. `parse_all` 要先消费头部 16 字节 checksum，FILE 条目从 `0x28` 起，
   否则第一个条目整体错位。
2. `read_string` 的长度是**字符数**，UTF-16 字节数要 ×2，
   中文文件名最容易在这里翻车。
3. `match_len` 只有 >553 才走 554 基数分支，553 及以下走
   3/6/13/44/299 档位。
4. SCRIPT 数据后紧邻其他资源，变长回填不能原位覆盖，
   必须新增节（本工具重建整个资源树进 `.au3new` 节，旧 `.rsrc` 保留但不再引用）。
5. FILETIME 高 32 位在前，与小端直觉相反。

## 测试与自建样本

```bash
python -m pytest -q
python tools/make_fixture.py --out fixtures/generated   # 生成自建样本
au3tool verify fixtures/generated/sample.exe
```

样本来源：`fixtures/sample.au3` 是自己写的脚本。在装有 AutoIt 的
Windows 上 `make_fixture.py` 用 Aut2Exe 编译它得到真实样本；
没有 Aut2Exe 时生成合成 PE fixture（SCRIPT 资源由本仓库 codec 构建），
任何平台都能端到端验证。CI 在 ubuntu + windows、Python 3.11/3.12 上跑全量测试。

核心正确性指标是 round-trip：`extract → repack → extract` 字节 100% 一致，
`verify` 命令与测试套件都以此为准。

## 已知限制

- 条目布局与 LAME 密钥推进按项目方案已验证的常量与坑点实现
  （取舍见 `docs/THINKING.md`）；magic 20 字节不透明保留、checksum 可校验。
  与真实 AutoIt 样本逐字节对照时若有出入，只需调整 codec 一层。
- 变长重打包需要 PE 头部有 40 字节空位放新节表项，没有空位时明确报错。
- 重打包后旧 `.rsrc` 节保留但不再被引用，文件体积会变大；不处理数字签名，
  签名会在改动后失效（自用脚本通常无签名）。
- v0.2 计划：GUI/TUI、图标/版本信息替换、批量处理、`--json` 输出。

## 结构

```
src/au3tool/codec.py      EA 头、LAME 常量、LZSS、adler32、FILETIME（纯函数）
src/au3tool/pe.py         最小 PE/资源解析与变长新增节替换
src/au3tool/commands/     info / extract / decompile / replace / verify
src/au3tool/cli.py        click 入口
tests/                    codec / PE / CLI 测试（覆盖全部坑点）
fixtures/sample.au3       自写样本源码
tools/make_fixture.py     自建样本生成（Aut2Exe 或合成 PE）
docs/THINKING.md          设计思考
```

## 许可

MIT，见 [LICENSE](LICENSE)。
