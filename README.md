# 洛克王国：世界 · PC 附近精灵检测（只读抓包）

一个面向 Windows 的本地只读查看工具：抓取本机 `TCP 8195` 游戏流量，在本地完成 TCP 重组、GCP 分帧、AES-128-CBC 解密和 protobuf 解析，在网页和置顶悬浮球中显示附近野生精灵、龙棋士(S5)及战斗信息。

> **本仓库仅包含 PC 版。**  
> **精灵数据**：仓库随附身高/体重尺度表 [`data/creature_size_ranges.json`](data/creature_size_ranges.json)（1175 条形态）和配置ID映射 [`data/npc_to_form.json`](data/npc_to_form.json)（3116 条），装好依赖即可计算身高/体重百分位。完整名称表、性格表等可选数据不随仓库提供，可按 [`data/README.md`](data/README.md) 的格式自备或自行更新。
>
> **免责声明**：这是非官方第三方工具，只读取本机网络流量并做本地解析；不读改游戏内存、不注入进程、不写存档、不伪造数据包，也不包含自动操作或键鼠模拟。使用第三方工具可能违反游戏用户协议并带来账号风险，请自行评估，优先使用小号。

## 功能

- **抓包与解析**：Npcap + Scapy 抓取本机 `TCP 8195`；TCP 分段重组 → GCP（magic `0x3366`）→ 从 `0x1002 ACK` 获取 AES-128 会话密钥 → `0x4013 DATA` AES-CBC 解密 → protobuf 解析。
- **场景实体**：`0x014a` 场景快照、`0x0413/0x0414` actor enter/leave、`0x0133` 玩家移动、`0x0152/0x015c` 场景切换。
- **精灵信息**：名字、等级、声音值及极值标签、身高/体重与百分位、异色/污染/炫彩、龙棋士外壳/大小/表情。
- **网页界面**：实时列表、搜索、声音/身高/体重筛选、仅稀有、仅牌子、排序、历史记录、CSV 导出；表格固定高度并支持内部滚动。
- **检索范围**：网页与悬浮球共享 `100m / 200m / ... / 1000m` 范围；离开实时 AOI 的实体最多保留 15 秒的最后位置并标为 `[历史]`，超时后从实时列表移除；SQLite 历史记录长期保留。
- **战斗面板**：解析战斗进入、回合开始/更新、结束等 opcode，显示敌方精灵及我方队伍信息。
- **置顶悬浮球**：显示当前范围内数量，单击展开列表，可拖动、右键菜单，悬浮球与网页范围同步。
- **本地存储**：SQLite 保存历史观察；历史写入错误会显示在历史页顶部。

## 环境

- Windows 10/11
- [Npcap](https://npcap.com/)（建议安装时勾选 WinPcap API-compatible Mode；抓不到包时可尝试管理员权限）
- Python 3.9+
- Python 依赖：

```powershell
pip install -r requirements.txt
# requirements.txt: cryptography>=41, scapy>=2.6
```

## 精灵数据表

`data/` 目录已随仓库提供：

- `creature_size_ranges.json`：1175 条形态的身高/体重上下限、默认区间标记、蛋组与 `npc_cfg_ids`（含 S5 新形态 3797~3824）
- `npc_to_form.json`：3116 条 `npc_cfg_id → 形态ID` 映射，用于关联实体与尺度表

以下文件不随仓库提供，按需放到 `data/` 目录（可选）：

- `species_names.json`
- `nature_names.json`

字段格式、单位、百分位公式和更新方法见 [`data/README.md`](data/README.md)。这些表来自游戏/第三方资料，随仓库提供的部分仅用于让工具开箱可用；如权利人提出异议会移除。`data/observations.db`、截图、抓包和用户配置由程序在本地生成，不提交到版本库。

## 使用

```powershell
# 启动本地网页：默认 http://127.0.0.1:8765/，在网页里选网卡并点“开始抓包”
python app.py

# 或启动即开始抓包（网卡名用 --list-ifaces 查询）
python app.py --list-ifaces
python app.py --live --iface "\Device\NPF_{...}"

# 打开置顶悬浮球
python app.py --overlay

# 离线回放已有抓包
python app.py --replay capture.pcapng
```

**关键顺序**：先启动工具并开始抓包，再启动游戏并登录。会话密钥只在下行 `0x1002 ACK` 中下发一次；如果游戏已经在线才打开工具，会显示无密钥，需要完全退出游戏后重新登录。

登录后如果列表为空，在游戏里传送或进出一次建筑/切换场景，触发新的场景快照。只允许运行一个工具实例（默认端口 `8765`）。

### 悬浮球

- 球上数字是当前检索范围内的野生精灵 + 龙棋士数量；右上角橙点表示有值得注意的目标。
- 左键按住拖动可改变位置并记住；单击展开/收起面板；右键菜单可打开网页、复位或退出。
- 面板内容：距离、名字/配置ID、龙棋士大小与表情、声音、身高体重 + 百分位、异色/污染/炫彩、玩家坐标与场景；顶部有开始/停止抓包、网页按钮和检索范围下拉框。
- 游戏用无边框窗口/窗口化时，悬浮球才能盖在游戏画面上。

### 恢复抓包前已建立的会话（可选）

正常情况下不需要。只有游戏在线、且客户端端口没变时，才可用：

```powershell
python app.py --seed-key <客户端端口>=<32位hex会话密钥>
```

密钥只对当前会话有效，重新登录后会变化；不要把会话密钥发给别人。

## 自检

直接使用仓库自带的两张数据表即可运行。使用合成的 GCP/TCP/pcapng 数据测试 TCP 重组、分段、AES、场景快照、actor enter/leave、移动距离、数据表补全、SQLite 历史和 pcapng 路径：

```powershell
python selftest_stream.py
```

预期输出类似：

```text
SELFTEST OK: actors [301, 302, 303, 304] | message 5 | sessions 1 | history rows 4
```

## 文件

| 文件 | 说明 |
|---|---|
| `app.py` | 入口：HTTP 服务 + 抓包管理 + 悬浮窗 + 回放 + 范围状态 |
| `roco_engine.py` | 流式解析引擎、数据表补全、战斗跟踪、SQLite 存储 |
| `rocom_decode.py` | pcap/pcapng 读取、L2/IP/TCP、GCP/AES、protobuf、ActorInfo 解析 |
| `selftest_stream.py` | 合成数据自检（使用仓库自带数据表） |
| `web/index.html` | 网页界面 |
| `requirements.txt` | Python 依赖 |
| `data/creature_size_ranges.json` | 精灵身高/体重尺度表（1175 条形态，含 S5 新形态） |
| `data/npc_to_form.json` | `npc_cfg_id` 到形态ID的映射（3116 条） |
| `data/README.md` | 数据表格式、单位、百分位公式和更新说明 |

## 说明与限制

- 工具只抓取选定网卡的 `tcp port 8195` 并在本地解析，不上传任何数据。
- 尺度表和协议字段来自游戏数据、公开研究资料与抓包分析；本项目不包含游戏客户端、APK、模型或音频，完整名称表与性格表不随仓库分发。
- 游戏更新可能改变 opcode、字段、加密或握手行为，届时解析可能失效。
- 游戏世界地图上的龙棋士通常只有外壳数据，真身信息在进入战斗后才下发。
- 本工具不能读取游戏内已捕捉宠物的完整数据（例如特长/特性等捕捉后才有的字段）；相关说明见协议研究资料。

## 致谢与参考

- 协议字段定义和解析思路参考了 [whoisnian/rocom-parse](https://github.com/whoisnian/rocom-parse) 与 [whoisnian/rocom-capture](https://github.com/whoisnian/rocom-capture) 的公开文档和实测记录。
- 早期研究还参考了 `roco.apk`（PCAPdroid 修改版 + Chaquopy）的实现思路；本项目未包含该 APK 或其源码。随仓库提供的尺度表来源见 [`data/README.md`](data/README.md) 和 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。
- 第三方依赖及其许可证见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

## 许可证

本项目代码采用 [MIT License](LICENSE)。第三方依赖遵循其自身许可。随仓库提供的 `data/creature_size_ranges.json` 与 `data/npc_to_form.json` 派生自游戏数据，权利归原权利人，不属于 MIT 许可范围；详见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。
