# 第三方依赖与研究资料说明

本仓库自身的代码采用 MIT License（见 [`LICENSE`](LICENSE)）。下列项目、依赖和数据不属于本项目代码，仓库未包含其源码或二进制文件。仓库随附的两张精灵尺度/映射数据表不属于 MIT 许可范围，见下文「游戏数据」。

## 运行时依赖（不随仓库打包）

- **Scapy** — GPL-2.0-only。用于实时抓包（`scapy.all.AsyncSniffer`）。通过 `pip install -r requirements.txt` 独立安装。
- **cryptography** — Apache-2.0 OR BSD-3-Clause。用于 AES-CBC 解密。独立安装。
- **Npcap** — 独立软件和许可，需用户自行从 https://npcap.com/ 安装；仓库不分发。

若使用 PyInstaller 等工具制作包含上述依赖的可执行文件，请自行确认并遵守相应许可证的分发义务；本仓库不提供打包好的二进制文件。

## 研究资料与致谢

- [whoisnian/rocom-parse](https://github.com/whoisnian/rocom-parse)
- [whoisnian/rocom-capture](https://github.com/whoisnian/rocom-capture)

上述仓库的协议字段说明和实测记录为本解析器提供了重要参考。审查时（2026-12-31）这两个仓库中未发现 LICENSE 文件，因此本说明不对其源代码作任何再许可声明，也没有将该仓库的源文件复制到本仓库。若你需要复用它们的代码，请先确认其授权条款。

- `roco.apk`（PCAPdroid v1.9.1 修改版 + Chaquopy）被用于理解移动端协议和数据表结构。本仓库不包含该 APK、其源代码、模板或地图；随附的精灵尺度表来源见下文。PCAPdroid 是 GPL-3.0 项目；如使用其应用或代码，请遵守其许可证。

## 游戏数据

游戏名称、精灵名称、体型范围等游戏数据可能受原权利人保护。本仓库不分发游戏客户端、APK、模型或音频。

为了让身高/体重百分位功能开箱可用，本仓库随附以下两张数据表（格式与字段说明见 [`data/README.md`](data/README.md)）：

- `data/creature_size_ranges.json`：1175 条形态的身高/体重上下限、默认区间标记、蛋组与 `npc_cfg_ids`。整理自用户提供的 `roco-kingdom-toolbox v2.3.0` 形态区间数据，并参考 `S5Season.lua`（JayeGT002/rocom-wiki-data）与实测抓包补入 S5 新形态 `3797~3824`。
- `data/npc_to_form.json`：3116 条 `npc_cfg_id → 形态ID` 映射，与尺度表中的 `npc_cfg_ids` 对应。

这两张表派生自游戏数据，权利归原权利人，不适用本仓库的 MIT 许可；此处仅用于工具功能兼容与学习研究。`species_names.json`、`nature_names.json` 等其余数据表不随仓库分发，用户可按格式自备。如权利人认为随附表格不妥，请联系仓库维护者，我们会删除或调整。
