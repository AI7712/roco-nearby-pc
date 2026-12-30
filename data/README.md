# `data/` 数据表说明

> **本仓库随附两张让身高/体重百分位开箱可用的数据表：**
> `creature_size_ranges.json`（1175 条形态的尺度区间）和 `npc_to_form.json`（3116 条配置ID到形态ID的映射）。
> 其余数据表（`species_names.json`、`nature_names.json`）不随仓库提供，可按本文格式自备。
> 所有数据表都只是本地 JSON 文件，更新时替换 `data/` 下的同名文件并重启工具即可，无需修改代码。

本地运行时还会在本目录生成 `observations.db`（SQLite 历史）、可能的 WAL/SHM 文件，以及 `overlay_pos.json`（悬浮球位置）；它们不应提交到版本库（已在 `.gitignore` 中忽略）。

## 随仓库提供的数据表

### 1. `creature_size_ranges.json`

形态 ID（JSON 字符串）到形态数据的映射，用于计算身高/体重百分位和显示区间。当前随仓库版本包含 1175 条形态（含 S5 新形态 `3797~3824`；其中 173 条为 `default_like_range` 默认区间，按未知处理）。

**百分位只读取 `*_raw` 字段；`*_m` / `*_kg` 仅用于显示区间。**

```json
{
  "3001": {
    "form_id": 3001,
    "name": "喵喵",
    "height_min_raw": 53,
    "height_max_raw": 75,
    "weight_min_raw": 3620,
    "weight_max_raw": 4600,
    "height_min_m": 0.53,
    "height_max_m": 0.75,
    "weight_min_kg": 3.62,
    "weight_max_kg": 4.6,
    "egg_groups": [6, 9],
    "npc_cfg_ids": [10014, 33402, 45001, 50343, 50366, 60001, 60201, 710001, 710024],
    "default_like_range": false
  }
}
```

字段说明：

| 字段 | 类型 | 说明 |
|---|---|---|
| （键） | 字符串 | 形态 ID（form ID），与 `form_id` 一致 |
| `form_id` | 整数 | 形态 ID |
| `name` | 字符串 | 显示名；没有 `species_names.json` 时用它补全名字 |
| `height_min_raw` / `height_max_raw` | 数值 | 身高原始上下限；`raw / 100 = 米` |
| `weight_min_raw` / `weight_max_raw` | 数值 | 体重原始上下限；`raw / 1000 = 千克` |
| `height_min_m` / `height_max_m` | 数值 | 身高区间（米），用于显示 |
| `weight_min_kg` / `weight_max_kg` | 数值 | 体重区间（千克），用于显示 |
| `egg_groups` | 整数数组 | 蛋组 ID，工具不用于百分位；更新时可保留 |
| `npc_cfg_ids` | 整数数组 | 该形态对应的 `npc_cfg_id` 列表，用于核对与溯源 |
| `default_like_range` | 布尔 | 为 `true` 时代表默认/占位区间，百分位按未知处理 |

计算规则：

- 百分位公式：`(raw - min_raw) / (max_raw - min_raw) * 100`。
- 区间无效（`max <= min`、缺字段）或实体值越界时，百分位显示未知而不截断。
- 体重百分位 `<= 2` 显示「小不点」，`>= 98` 显示「大块头」。

### 2. `npc_to_form.json`

`npc_cfg_id`（JSON 字符串）到形态 ID（整数）的映射，用来把抓到的实体配置ID关联到上表的形态：

```json
{
  "10014": 3001
}
```

- 当前随仓库版本包含 3116 条映射。
- 形态 ID 必须是 `creature_size_ranges.json` 中存在的键，否则该实体无法计算百分位。
- 该映射与 `creature_size_ranges.json` 中各形态的 `npc_cfg_ids` 一一对应；新增形态时请同时更新两处。

## 可选自备的数据表

### 3. `species_names.json`

`npc_cfg_id`（JSON 字符串）到显示名的映射；存在时会覆盖体型表里的 `name`：

```json
{
  "10014": "示例精灵名"
}
```

### 4. `nature_names.json`

性格 ID（从 0 开始的数组下标）到名称的数组，用于战斗面板显示性格：

```json
["示例性格 0", "示例性格 1"]
```

## 更新数据表

1. 先备份原来的 `data/creature_size_ranges.json` 和 `data/npc_to_form.json`。
2. 用 UTF-8 编码的 JSON 编辑，保持现有字段名和类型；建议保留每条记录的 `form_id`、`npc_cfg_ids` 与上下限字段。
3. 新增或调整形态时，同步更新 `creature_size_ranges.json` 和 `npc_to_form.json`，并确认 `*_m` / `*_kg` 与 `*_raw` 的换算一致（米 = raw/100，千克 = raw/1000）。
4. 没有可靠上下限的形态，请把 `default_like_range` 设为 `true`，而不是填入错误区间。
5. 替换文件后重启工具，运行 `python selftest_stream.py` 检查；自检使用仓库随附的两张表，预期输出 `SELFTEST OK`。
6. 如果你在 fork 中提交数据更新，请确认你有权再分发相应数据。

## 数据缺失时的行为

- 程序正常启动，网页与悬浮球仍可用。
- 缺少 `creature_size_ranges.json` 或 `npc_to_form.json`：实体仍显示原始身高/体重数值，但百分位和体型区间为未知，名字回退到 `species_names.json`（若存在）或 `#<npc_cfg_id>`。
- 缺少 `species_names.json`：名字优先用 `creature_size_ranges.json` 中的 `name` 补全。
- 缺少 `nature_names.json`：战斗面板的性格显示「未知」。
- `selftest_stream.py` 需要随仓库提供的两张表；按本仓库默认目录运行时无需额外准备。
