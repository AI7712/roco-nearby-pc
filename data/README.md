# `data/` 数据表说明

> **本仓库不包含以下精灵数据表。**  
> 这些数据来自游戏/第三方资料，仓库不分发；请使用你有权使用的数据，将文件放在本目录下。没有这些文件时程序仍可启动，但名字会显示 `#配置ID`，身高/体重百分位为未知。

本地运行时还会在本目录生成 `observations.db`（SQLite 历史）、可能的 WAL/SHM 文件，以及 `overlay_pos.json`（悬浮球位置）；它们不应提交到版本库（已在 `.gitignore` 中忽略）。

## 1. `species_names.json`

`npc_cfg_id`（JSON 字符串）到显示名的映射：

```json
{
  "10014": "示例精灵名"
}
```

## 2. `npc_to_form.json`

`npc_cfg_id`（字符串）到形态 ID 的映射：

```json
{
  "10014": 10014
}
```

## 3. `creature_size_ranges.json`

形态 ID 到形态数据的映射。百分位只使用 `*_raw` 字段；`*_m` / `*_kg` 用于显示范围。

```json
{
  "10014": {
    "name": "示例形态名",
    "height_min_raw": 50,
    "height_max_raw": 75,
    "weight_min_raw": 3000,
    "weight_max_raw": 4500,
    "height_min_m": 0.50,
    "height_max_m": 0.75,
    "weight_min_kg": 3.0,
    "weight_max_kg": 4.5,
    "default_like_range": false
  }
}
```

- 高度原始值单位换算：`raw / 100 = 米`；体重：`raw / 1000 = 千克`。
- 百分位公式：`(raw - min_raw) / (max_raw - min_raw) * 100`。
- `default_like_range` 为真时，或区间无效/实体值越界时，百分位显示未知而不截断。

## 4. `nature_names.json`

性格 ID（从 0 开始的数组下标）到名称的数组，用于战斗面板显示性格：

```json
["示例性格 0", "示例性格 1"]
```

## 数据缺失时的行为

- 程序正常启动，网页与悬浮球仍可用。
- 名称退化为 `#<npc_cfg_id>`；身高/体重仍显示原始数值，但百分位为未知。
- 战斗性格显示“未知”。
- `selftest_stream.py` 会补全名称/百分位，因此需要这些数据表才能通过；仓库不随附测试数据。
