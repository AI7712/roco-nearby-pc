# 第三方依赖与研究资料说明

本仓库自身的代码采用 MIT License（见 [`LICENSE`](LICENSE)）。下列项目、依赖和数据不属于本项目代码，仓库未包含其源码、二进制或数据文件。

## 运行时依赖（不随仓库打包）

- **Scapy** — GPL-2.0-only。用于实时抓包（`scapy.all.AsyncSniffer`）。通过 `pip install -r requirements.txt` 独立安装。
- **cryptography** — Apache-2.0 OR BSD-3-Clause。用于 AES-CBC 解密。独立安装。
- **Npcap** — 独立软件和许可，需用户自行从 https://npcap.com/ 安装；仓库不分发。

若使用 PyInstaller 等工具制作包含上述依赖的可执行文件，请自行确认并遵守相应许可证的分发义务；本仓库不提供打包好的二进制文件。

## 研究资料与致谢

- [whoisnian/rocom-parse](https://github.com/whoisnian/rocom-parse)
- [whoisnian/rocom-capture](https://github.com/whoisnian/rocom-capture)

上述仓库的协议字段说明和实测记录为本解析器提供了重要参考。审查时（2026-12-31）这两个仓库中未发现 LICENSE 文件，因此本说明不对其源代码作任何再许可声明，也没有将该仓库的源文件复制到本仓库。若你需要复用它们的代码，请先确认其授权条款。

- `roco.apk`（PCAPdroid v1.9.1 修改版 + Chaquopy）被用于理解移动端协议和数据表结构。本仓库不包含该 APK、其源代码、模板、地图或数据表。PCAPdroid 是 GPL-3.0 项目；如使用其应用或代码，请遵守其许可证。

## 游戏数据

游戏名称、精灵名称、体型范围等游戏数据可能受原权利人保护。本仓库不分发游戏客户端、APK、模型、音频或精灵数据表。`data/README.md` 只描述用户自备数据时应提供的格式。
