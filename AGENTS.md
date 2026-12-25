# AGENTS.md

- 先读 `docs/THINKING.md` 再改代码；格式层只动 `src/au3tool/codec.py`，
  PE 层只动 `src/au3tool/pe.py`，CLI 子命令在 `src/au3tool/commands/`。
- 最高优先级指标：round-trip（extract → repack → extract）字节 100% 一致，
  任何改动先跑 `pytest` 再提交。
- 测试样本只能自建（`fixtures/sample.au3` / 合成 PE），仓库绝不放第三方 exe。
- 注释与 README 用简体中文；提交信息简短。
- myAut2Exe 是外部依赖，缺失时明确提示、不崩溃，不要把它绑进核心库。
