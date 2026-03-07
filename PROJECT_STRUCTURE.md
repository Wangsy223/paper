# 项目目录结构概览

下面是工作区中项目的目录与主要文件的简要说明（基于提供的附件结构）。

## 根目录

- `README.md`：项目说明文档。
- `requirements.txt`：全局 Python 依赖（子项目下也有一份）。
- `.gitignore`、`.env`：版本控制与环境配置。

## IDS_lab/

主子项目目录，包含测试、配置、数据与源码：

- 顶层测试与脚本：
  - `test_hardener.py`, `test_llm.py`, `test_variant.py`, `test_wrapper.py`, `verify_pipeline.py`
  - 子项目的 `requirements.txt`
- `configs/`
  - `suricata.yaml`：Suricata 配置文件
- `data/`
  - `knowledge/`：例如 `variant.json`
  - `poc_seeds/`：示例 PoC，如 `example_sql_injection.txt`, `goby2ids.json`
  - `tests/`：pcap 测试文件（`robustness.pcap`, `verify.pcap`）
  - `trace_logs/`, `variants/`：目录占位或示例文件（含 `.gitkeep`、`test.pcap`）
- `logs/`
  - `eve.json`, `experiment_trace.jsonl`
- `results/`：运行输出/结果目录
- `rules/`
  - `test.rules`, `test_match.rules`：规则示例
- `scripts/`
  - `install_deps.sh`
- `src/`：主要源码
  - 顶层模块：`llm_client.py`, `main.py`, `suricata_wrapper.py`
  - `detector/`：`suricata_wrapper.py`
  - `generator/`：`variant_engine.py`
  - `optimizer/`：`rule_hardener.py`

## 简短说明与建议

- 该仓库以 `IDS_lab` 子目录为主，包含数据、规则、日志与源码，适合做入侵检测规则生成/强化相关的研究。
- 如需更详细的关联图（模块间调用关系）或将此文档加入 `IDS_lab/` 下的 `README.md`，我可以继续生成并提交修改。
