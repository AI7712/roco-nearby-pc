"""流式解析引擎：实时抓包 / pcap 回放 → 附近野生精灵（声音、体型、标记）。

思路对齐 roco.apk（PCAPdroid + Chaquopy + GCP/AES/protobuf 解析 + 内置数据表），
但 PC 端用 Npcap（scapy）抓 TCP 8195，解析逻辑在 Python 里完成。
"""
from __future__ import annotations

import json
import math
import os
import sqlite3
import struct
import sys
import threading
import time

import rocom_decode as D

PORT = 8195
HERE = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(HERE, "data")

# ZoneSceneMoveReq 的字段 wire type（Port 自 rocom-capture internal/scene/parse.go）
_MOVE_WIRE = {1: 0, 2: 2, 3: 2, 4: 2, 5: 2, 6: 0, 7: 0, 8: 0, 12: 2, 14: 0, 15: 2, 17: 0, 18: 0, 19: 2, 20: 0}


# ---------------------------------------------------------------- 数据表
class Enricher:
    def __init__(self, data_dir: str = DATA_DIR):
        def load(name):
            p = os.path.join(data_dir, name)
            return json.load(open(p, encoding="utf-8")) if os.path.isfile(p) else {}
        self.species = load("species_names.json")
        self.n2f = load("npc_to_form.json")
        self.ranges = load("creature_size_ranges.json")

    @staticmethod
    def _pct(raw, rng, prefix):
        if not rng or rng.get("default_like_range"):
            return None, "unknown"
        lo = rng.get(prefix + "_min_raw")
        hi = rng.get(prefix + "_max_raw")
        if not isinstance(lo, (int, float)) or not isinstance(hi, (int, float)) or hi <= lo:
            return None, "unknown"
        if raw < lo or raw > hi:
            return None, "out_of_range"
        return round((raw - lo) / (hi - lo) * 100.0, 2), "ok"

    def enrich(self, a: dict) -> dict:
        cfg = a.get("cfg_id", 0)
        name = str(self.species.get(str(cfg), "") or "")
        form = self.n2f.get(str(cfg))
        rng = self.ranges.get(str(form)) if form is not None else None
        if not name and rng:
            name = rng.get("name", "")
        if not name:
            name = "龙棋士" if a.get("is_chess") else f"#{cfg}"
        h_pct, h_st = self._pct(a.get("height", 0), rng, "height")
        w_pct, w_st = self._pct(a.get("weight", 0), rng, "weight")
        v = int(a.get("voice", 0) or 0)
        # 游戏牌子的声音门槛是前后各 2%：[-100,-96] 粗嗓门 / [96,100] 婉转声
        vlabel = "婉转声" if v >= 96 else ("粗嗓门" if v <= -96 else "")
        medals = []
        if w_pct is not None:
            if w_pct <= 2.0:
                medals.append("小不点")
            if w_pct >= 98.0:
                medals.append("大块头")
        if v >= 96:
            medals.append("婉转声")
        if v <= -96:
            medals.append("粗嗓门")
        a = dict(a)
        a.update({
            "name": name,
            "form_id": form,
            "voice_label": vlabel,
            "height_m": round((a.get("height", 0) or 0) / 100.0, 3),
            "weight_kg": round((a.get("weight", 0) or 0) / 1000.0, 3),
            "height_pct": h_pct, "height_pct_status": h_st,
            "weight_pct": w_pct, "weight_pct_status": w_st,
            "medals": medals,
            "range": {
                "height_min_m": rng.get("height_min_m"), "height_max_m": rng.get("height_max_m"),
                "weight_min_kg": rng.get("weight_min_kg"), "weight_max_kg": rng.get("weight_max_kg"),
            } if rng else None,
            "default_like_range": bool(rng and rng.get("default_like_range")),
        })
        return a


# ---------------------------------------------------------------- 对战解析
# 对齐 roco.apk 的 battle.py（enemy-only，2026-10-28 PC 抓包验证）：
#   4886 (0x1316) 战斗进入：root.6(context) → 1=battle_id, 6=sides → side.2=单位
#   4900 (0x1324) 更新：root.1(batch) → 2(event) → 58/59(change) → 10/9(wrapper)
#   4890 (0x131a) 回合：root.3(batch) → 2(event) → 44 → 8(side) → 3(wrapper)
#   4908 (0x132c) 战斗结束：root.1(summary) → 19=battle_id
# 单位 wrapper 形状：field1=detail、field2=state，和战斗消息里的 PetData 字段一致：
#   detail: 2=game_id, 3=name, 7=nature_id, 10=level, 15=form_id, 26=height,
#           27=weight, 47=blood_id, 93=voice
#   state: 1=slot_id, 21=game, 22=form, 23=name
_BATTLE_OPCODES = (4886, 4900, 4890, 4908)


def _pb_children(buf, n):
    return [v for num, wt, v in D._scan_fields(buf) if num == n and wt == 2]


def _pb_number(buf, n):
    for num, wt, v in D._scan_fields(buf):
        if num == n and wt == 0:
            return v
    return None


def _pb_text(buf, n):
    for num, wt, v in D._scan_fields(buf):
        if num == n and wt == 2:
            try:
                return v.decode("utf-8").rstrip("\x00")
            except Exception:
                return ""
    return ""


def _i64(v):
    return v - (1 << 64) if v >= (1 << 63) else v


class BattleTracker:
    def __init__(self, enricher: Enricher):
        self.enr = enricher
        try:
            self.nature_names = json.load(open(os.path.join(DATA_DIR, "nature_names.json"), encoding="utf-8"))
        except Exception:
            self.nature_names = []
        self.reset("未在战斗", time.time())
        self.battle_id = None

    def reset(self, status, ts):
        self.active = False
        self.enemies = {}
        self.allies = {}
        self.enemy_side = None
        self.status = status
        self.updated_ts = ts
        self.source_opcode = None
        self.last_update_ts = 0.0
        self.last_update_keys = set()

    @staticmethod
    def _is_state(x):
        return _pb_number(x, 1) is not None and (
            _pb_number(x, 21) is not None or _pb_number(x, 22) is not None or _pb_text(x, 23))

    def _unit(self, wrapper):
        c1 = _pb_children(wrapper, 1)
        c2 = _pb_children(wrapper, 2)
        if len(c1) != 1 or len(c2) != 1:
            return None
        a, b = c1[0], c2[0]
        # 兼容两种字段顺序：APK 的 detail=1/state=2，以及当前 PC 版 state=1/detail=2
        if self._is_state(a) and not self._is_state(b):
            state, detail = a, b
        elif self._is_state(b) and not self._is_state(a):
            state, detail = b, a
        else:
            detail, state = a, b
        slot = _pb_number(state, 1)
        side_raw = _pb_number(state, 2)
        side = _i64(side_raw) if side_raw is not None else None
        game = _pb_number(detail, 2)
        form = _pb_number(detail, 15)
        name = _pb_text(detail, 3)
        rng = self.enr.ranges.get(str(form)) if form is not None else None
        if not name and rng:
            name = rng.get("name", "")
        if not name and form == 9006:
            name = "龙棋士"
        if not name and form is not None:
            name = f"#{form}"
        if slot is None or game is None or form is None or not name:
            return None
        for n, expected in ((21, game), (22, form)):
            actual = _pb_number(state, n)
            if actual is not None and actual != expected:
                return None
        st_name = _pb_text(state, 23)
        if st_name and st_name != name:
            return None
        voice = _pb_number(detail, 93)
        if voice is not None:
            voice = _i64(voice)
            if voice < -100 or voice > 100:
                return None
        height = _pb_number(detail, 26)
        weight = _pb_number(detail, 27)
        blood = _pb_number(detail, 47)
        nature = _pb_number(detail, 7)
        level = _pb_number(detail, 10)
        nn = self.nature_names[nature] if (nature is not None and 0 <= nature < len(self.nature_names)) else "未知"
        result = {
            "slot_id": str(slot),
            "side": side,
            "game_id": game,
            "form_id": form,
            "name": name,
            "level": level,
            "height": height,
            "weight": weight,
            "height_m": round(height / 100.0, 3) if isinstance(height, int) else None,
            "weight_kg": round(weight / 1000.0, 3) if isinstance(weight, int) else None,
            "voice": voice,
            "blood_id": blood,
            "nature_id": nature,
            "nature_name": nn or "未知",
            "blood_name": {23: "污染血脉", 24: "奇异血脉"}.get(blood),
            "height_pct": None,
            "weight_pct": None,
            "size_range_source": None,
        }
        # 龙棋士（conf 1646 / base 9006）是护盾外壳：服务器给它自己的 height/weight/voice
        # 是棋子的默认值（例如 0.19m / 1.231kg / voice 6），不是身后精灵的数据。
        is_shell = bool(form == 9006 or game == 1646 or name == "龙棋士")
        result["is_shell"] = is_shell
        if not is_shell and rng and not rng.get("default_like_range"):
            hp, _hs = Enricher._pct(height, rng, "height") if height is not None else (None, "unknown")
            wp, _ws = Enricher._pct(weight, rng, "weight") if weight is not None else (None, "unknown")
            result["height_pct"] = hp
            result["weight_pct"] = wp
            result["size_range_source"] = "static_toolbox_table"
        medals = []
        if not is_shell:
            wpct = result.get("weight_pct")
            if wpct is not None:
                if wpct <= 2.0:
                    medals.append("小不点")
                if wpct >= 98.0:
                    medals.append("大块头")
            if voice is not None:
                if voice >= 96:
                    medals.append("婉转声")
                if voice <= -96:
                    medals.append("粗嗓门")
        result["medals"] = medals
        return result

    def _scan_units(self, buf, depth=0, max_depth=5):
        """在战斗消息里递归找“单位 wrapper”（字段1/2 各一个）：当前版本 0x1316 的
        队伍在 context.5.2，不同于 APK 的 context.6；递归查找更稳。"""
        out = []
        try:
            fields = list(D._scan_fields(buf))
        except Exception:
            return out
        for n, wt, v in fields:
            if wt != 2:
                continue
            u = self._unit(v)
            if u is not None:
                out.append(u)
                continue
            if depth < max_depth and len(v) >= 4:
                out.extend(self._scan_units(v, depth + 1, max_depth))
        return out

    def accept(self, opcode, body, ts):
        if opcode not in _BATTLE_OPCODES:
            return False
        if opcode == 4886:
            contexts = _pb_children(body, 6)
            if len(contexts) != 1:
                return False
            context = contexts[0]
            battle_id = _pb_number(context, 1)
            if not battle_id:
                return False
            new_battle = str(battle_id) != self.battle_id
            if new_battle:
                self.reset("已进入新战斗，等待敌方信息", ts)
                self.battle_id = str(battle_id)
            units = self._scan_units(context)
            if not units:
                return new_battle
            # side=1 是敌方（当前 PC 版 0x1316 的单位 state.2）；没有 side 时退化为
            # 旧 APK 结构（按 slot 分组）或按数量少的一方判敌方
            by_side = {}
            for u in units:
                by_side.setdefault(u.get("side"), []).append(u)
            if 1 in by_side:
                enemy_side = 1
            elif len(by_side) == 1:
                enemy_side = next(iter(by_side))
            else:
                enemy_side = min(by_side, key=lambda s: len(by_side[s]))
            enemies, allies = {}, {}
            for u in units:
                sid = u["slot_id"]
                if u.get("side") == enemy_side:
                    enemies[sid] = u
                else:
                    allies[sid] = u
            if not enemies:
                enemy_side = next(iter(by_side))
                enemies = {u["slot_id"]: u for u in units}
                allies = {}
            self.reset("战斗中", ts)
            self.battle_id = str(battle_id)
            self.enemy_side = enemy_side
            self.enemies = enemies
            self.allies = allies
            self.active = True
            self.updated_ts = ts
            self.source_opcode = opcode
            self.last_update_ts = ts
            self.last_update_keys = {("e", s) for s in enemies} | {("a", s) for s in allies}
            return True
        if opcode == 4908:
            summaries = _pb_children(body, 1)
            if not self.active or len(summaries) != 1:
                return False
            if str(_pb_number(summaries[0], 19)) != str(self.battle_id):
                return False
            self.reset("战斗已结束", ts)
            self.updated_ts = ts
            self.source_opcode = opcode
            return True
        if not self.active:
            return False
        # 4890/4900 的更新：同样递归找单位 wrapper，按 (side, slot) 合并到已有队伍。
        units = self._scan_units(body)
        touched = set()
        for u in units:
            sid = u["slot_id"]
            side = u.get("side")
            if side == self.enemy_side and sid in self.enemies:
                self.enemies[sid] = u
                touched.add(("e", sid))
            elif side == self.enemy_side and self.enemy_side is not None:
                # 敌方槽位变化（例如龙棋士 1646/9006 被打破后现出真身）：保留原槽位映射
                if len(self.enemies) == 1 or sid in self.enemies:
                    self.enemies[sid] = u
                    touched.add(("e", sid))
            elif sid in self.allies and (side is None or side != self.enemy_side):
                self.allies[sid] = u
                touched.add(("a", sid))
            elif side is None and sid in self.enemies:
                self.enemies[sid] = u
                touched.add(("e", sid))
        if touched:
            self.last_update_ts = ts
            self.last_update_keys = touched
        self.updated_ts = ts
        self.source_opcode = opcode
        return True

    def snapshot(self, now=None):
        if now is None:
            now = time.time()
        def pack(d, group):
            out = []
            for e in d.values():
                x = dict(e)
                x["recent"] = bool(self.last_update_ts and now - self.last_update_ts < 4.0 and
                                   (group, e["slot_id"]) in self.last_update_keys)
                out.append(x)
            out.sort(key=lambda x: (int(x.get("slot_id") or 0) if str(x.get("slot_id")).isdigit() else 999, x.get("name", "")))
            return out
        return {
            "active": bool(self.active),
            "status": self.status,
            "battle_id": self.battle_id,
            "enemy_side": self.enemy_side,
            "updated_ts": self.updated_ts,
            "age": round(now - self.updated_ts, 1) if self.updated_ts else None,
            "source_opcode": self.source_opcode,
            "last_update_age": round(now - self.last_update_ts, 1) if self.last_update_ts else None,
            "enemies": pack(self.enemies, "e"),
            "allies": pack(self.allies, "a"),
        }


# ---------------------------------------------------------------- SQLite
_COLUMNS = [
    "key", "name", "cfg_id", "form_id", "actor_id", "is_wild_pet", "is_chess", "is_big_chess",
    "lv", "voice", "voice_label", "height_raw", "weight_raw", "height_m", "weight_kg",
    "height_pct", "weight_pct", "height_pct_status", "weight_pct_status",
    "shiny", "polluted", "colorful", "glass_value",
    "scene_cfg", "scene_res", "x", "y", "z", "distance_m",
    "first_seen", "last_seen", "seen", "source_opcode", "session",
    "chess_emotion_id", "chess_drop_dice",
]

# 离开 AOI 的实体只保留 15 秒作为 [历史] 条目；到期后从实时状态移除。
# SQLite 历史记录页是独立的长期档案，不受这个时限影响。
STALE_RETAIN_SECONDS = 15.0


class Store:
    def __init__(self, path: str):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self.db.execute("PRAGMA journal_mode=WAL")
        cols = ", ".join(f'"{c}"' for c in _COLUMNS)
        self.db.execute(f"CREATE TABLE IF NOT EXISTS creatures ({cols}, PRIMARY KEY (key))")
        self.db.commit()
        self.lock = threading.Lock()

    def upsert(self, a: dict):
        vals = []
        for c in _COLUMNS:
            if c == "key":
                vals.append(str(a.get("session", "")) + "|" + str(a.get("actor_id", "")))
            elif c == "height_raw":
                vals.append(a.get("height", 0))
            elif c == "weight_raw":
                vals.append(a.get("weight", 0))
            elif c in ("x", "y", "z"):
                vals.append((a.get("pos") or {}).get(c, 0))
            elif c in ("is_wild_pet", "is_chess", "is_big_chess", "shiny", "polluted", "colorful",
                       "chess_drop_dice", "seen"):
                vals.append(1 if a.get(c) else 0)
            elif c == "first_seen":
                vals.append(a.get("first_seen"))
            elif c == "last_seen":
                vals.append(a.get("last_seen"))
            elif c == "source_opcode":
                vals.append(a.get("source_opcode"))
            elif c == "distance_m":
                vals.append(a.get("distance_m"))
            elif c == "actor_id":
                # 游戏 actor_id 是无符号 64 位，可能大于 SQLite 的 2^63-1；
                # 作为字符串保存，避免 OverflowError 导致整条历史写入失败。
                v = a.get("actor_id")
                vals.append(None if v is None else str(v))
            else:
                vals.append(a.get(c))
        q = "INSERT OR REPLACE INTO creatures (" + ",".join(f'"{c}"' for c in _COLUMNS) + ") VALUES (" + \
            ",".join("?" for _ in _COLUMNS) + ")"
        with self.lock:
            self.db.execute(q, vals)
            self.db.commit()

    def recent(self, limit: int = 300):
        limit = max(1, min(int(limit), 2000))
        with self.lock:
            cur = self.db.execute(f"SELECT * FROM creatures ORDER BY last_seen DESC LIMIT {limit}")
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

    def clear(self):
        with self.lock:
            self.db.execute("DELETE FROM creatures")
            self.db.commit()


# ---------------------------------------------------------------- 协议小工具
def _ip_str(raw: bytes) -> str:
    if len(raw) == 4:
        return ".".join(str(b) for b in raw)
    if len(raw) == 16:
        import ipaddress
        return str(ipaddress.IPv6Address(raw))
    return raw.hex()


def _parse_pos_varints(b: bytes):
    p = {}
    for n, wt, v in D._scan_fields(b):
        if wt != 0 or n not in (1, 2, 3):
            return None
        p[{1: "x", 2: "y", 3: "z"}[n]] = D._i32(v)
    return p if len(p) == 3 else None


def _decode_move_req(b: bytes):
    i = 0
    n = len(b)
    pos = None
    consumed = 0
    while i < n:
        try:
            tag, j = D._read_varint(b, i)
        except ValueError:
            break
        num = tag >> 3
        wt = tag & 7
        if num not in _MOVE_WIRE or _MOVE_WIRE[num] != wt:
            break
        k = j
        if wt == 0:
            try:
                _v, k = D._read_varint(b, k)
            except ValueError:
                break
        elif wt == 2:
            try:
                ln, k = D._read_varint(b, k)
            except ValueError:
                break
            if k + ln > n:
                break
            sub = b[k:k + ln]
            k += ln
            if num == 2:
                p = _parse_pos_varints(sub)
                if p is None:
                    break
                pos = p
        consumed = k
        i = k
    return pos, consumed


def parse_move_req(app_body: bytes):
    body = app_body
    idx = body.find(b"tsf4g")
    if idx >= 0:
        body = body[:idx]
    best, best_c = None, -1
    for start in range(0, min(len(body), 16) + 1):
        p, c = _decode_move_req(body[start:])
        if p is not None and c > best_c:
            best, best_c = p, c
    return best


def parse_teleport_pos(body: bytes):
    for n, wt, v in D._scan_fields(body):
        if n == 14 and wt == 2:
            for n2, wt2, v2 in D._scan_fields(v):
                if n2 == 1 and wt2 == 2:
                    return _parse_pos_varints(v2)
    return None


def parse_actor_leave(body: bytes):
    ids = []
    for n1, wt1, acts in D._scan_fields(body):
        if n1 != 1 or wt1 != 2:
            continue
        for n2, wt2, leave in D._scan_fields(acts):
            if n2 != 2 or wt2 != 2:
                continue
            for n3, wt3, v in D._scan_fields(leave):
                if n3 != 1:
                    continue
                if wt3 == 0:
                    ids.append(v)
                elif wt3 == 2:
                    j = 0
                    while j < len(v):
                        try:
                            x, j = D._read_varint(v, j)
                        except ValueError:
                            break
                        ids.append(x)
    return ids


def parse_spatial_1044_records(body: bytes):
    """0x0414 里空间 AOI 记录分支：body.1 / 1 / 1 → record，record.1 == 6。

    与 roco.apk 的 spatial_1044_records 一致；record 本身是 ActorInfo 形状
    （field 11 wrapper），交由 decode._parse_actor 解析。
    """
    for n1, wt1, outer in D._scan_fields(body):
        if n1 != 1 or wt1 != 2:
            continue
        for n2, wt2, batch in D._scan_fields(outer):
            if n2 != 1 or wt2 != 2:
                continue
            for n3, wt3, rec in D._scan_fields(batch):
                if n3 != 1 or wt3 != 2:
                    continue
                for n4, wt4, v in D._scan_fields(rec):
                    if n4 == 1 and wt4 == 0 and v == 6:
                        yield rec
                        break


# ---------------------------------------------------------------- TCP/GCP 流
class _DirStream:
    def __init__(self):
        self.next_seq = None
        self.pending = {}  # seq -> (payload, ts)
        self.buf = bytearray()

    def feed(self, seq: int, payload: bytes, ts: float):
        if not payload:
            return []
        # 服务器会插入 6 字节全零的 TCP 探测/保活分段，序号与紧随其后的真实帧相同。
        # 若把它并入流，会把真实帧的前 6 字节当成重复而裁掉，导致 0x1002 密钥帧
        # （以及 0x2002）被破坏。GCP 真帧至少 21 字节且以 33 66 开头，安全忽略。
        if len(payload) <= 8 and not any(payload):
            return []
        if self.next_seq is None:
            self.next_seq = seq
        if seq < self.next_seq:
            cut = self.next_seq - seq
            if cut >= len(payload):
                return self._drain(ts, [])
            payload = payload[cut:]
            seq = self.next_seq
        if seq > self.next_seq:
            old = self.pending.get(seq)
            if old is None or len(old[0]) < len(payload):
                self.pending[seq] = (payload, ts)
            return self._drain(ts, [])
        self.buf += payload
        self.next_seq += len(payload)
        return self._drain(ts, [])

    def _drain(self, ts, out):
        while True:
            if self.next_seq in self.pending:
                p, _t = self.pending.pop(self.next_seq)
                self.buf += p
                self.next_seq += len(p)
                continue
            if self.pending:
                mn = min(self.pending)
                oldest = min(t for _p, t in self.pending.values())
                if mn > self.next_seq and ts - oldest > 1.5:
                    self.next_seq = mn
                    continue
            break
        if not self.buf:
            return out
        pkts, rest = D._deframe(bytes(self.buf))
        self.buf = bytearray(rest)
        out.extend(pkts)
        return out


class StreamEngine:
    def __init__(self, store: Store | None = None, enricher: Enricher | None = None,
                 seed_keys: dict | None = None):
        self._lock = threading.RLock()
        self.flows = {}
        self.store = store
        self.enr = enricher or Enricher()
        self.battle = BattleTracker(self.enr)
        self.seed_keys = dict(seed_keys or {})  # 客户端端口(int) -> 16 字节密钥（手动恢复旧会话用）
        self.store_error = ""
        self.store_errors = 0
        self.stats = {"tcp_segments": 0, "gcp_frames": 0, "data_messages": 0,
                      "ack_keys": 0, "bad_key": 0, "no_key_frames": 0, "sessions": 0,
                      "short_key_frames": 0, "frames_c2s": 0, "frames_s2c": 0}
        self.opcode_counts = {}
        self.cmd_counts = {}
        self.started_at = time.time()

    # ---- 输入 ----
    def process_packet(self, linktype: int, raw: bytes, ts: float):
        ip_raw = D._l3_payload(linktype, raw)
        if not ip_raw:
            return
        ip = D._parse_ip(ip_raw)
        if not ip:
            return
        t = D._parse_tcp(ip["tcp"])
        if not t:
            return
        sport, dport, seq, payload, _flags = t
        if sport != PORT and dport != PORT:
            return
        self._handle_tcp(_ip_str(ip["src"]), _ip_str(ip["dst"]), sport, dport, seq, payload, ts)

    def on_scapy(self, pkt):
        try:
            from scapy.layers.inet import TCP
            if not pkt.haslayer(TCP):
                return
            tcp = pkt[TCP]
            ip = pkt.getlayer("IP") or pkt.getlayer("IPv6")
            if ip is None:
                return
            self._handle_tcp(str(ip.src), str(ip.dst), int(tcp.sport), int(tcp.dport),
                             int(tcp.seq), bytes(tcp.payload), float(getattr(pkt, "time", time.time())))
        except Exception:
            pass

    def _get_flow(self, fid):
        f = self.flows.get(fid)
        if f is None:
            f = {"fid": fid, "c2s": _DirStream(), "s2c": _DirStream(), "key": None,
                 "key_verified": False, "key_candidates": [], "pending": [],
                 "scene_cfg": 0, "scene_res": 0, "player_pos": None, "actors": {},
                 "left_actors": {}, "last_ts": 0.0}
            self.flows[fid] = f
            self.stats["sessions"] = len(self.flows)
            # 手动种子密钥：按客户端端口恢复已在抓包前建立的会话
            sk = self.seed_keys.get(fid[1])
            if sk:
                f["key"] = bytes(sk)
                f["key_verified"] = True
                f["key_candidates"].append(bytes(sk))
        return f

    def _handle_tcp(self, src, dst, sport, dport, seq, payload, ts):
        with self._lock:
            if sport == PORT and dport == PORT:
                return
            c2s = dport == PORT
            if c2s:
                fid = (src, sport, dst, dport)
            else:
                fid = (dst, dport, src, sport)
            f = self._get_flow(fid)
            f["last_ts"] = ts
            self.stats["tcp_segments"] += 1
            stream = f["c2s"] if c2s else f["s2c"]
            frames = stream.feed(int(seq), payload or b"", ts)
            for p in frames:
                self.stats["gcp_frames"] += 1
                self.stats["frames_c2s" if c2s else "frames_s2c"] += 1
                self._on_frame(f, c2s, p, ts)

    def _on_frame(self, f, c2s, p, ts):
        cmd = p["cmd"]
        self.cmd_counts[cmd] = self.cmd_counts.get(cmd, 0) + 1
        if cmd != 0x4013:
            # 只有 0x1002 ACK 携带会话密钥（header_extra[2:18]）。
            # 不要把 0x9001 心跳等帧当成密钥候选，否则每帧都会反复尝试解密，
            # 既慢又可能把抓包线程拖住导致丢包。
            if cmd == 0x1002:
                if len(p["extra"]) >= 18:
                    cand = bytes(p["extra"][2:18])
                    self.stats["ack_keys"] += 1
                    f["key"] = cand
                    f["key_verified"] = False
                    if cand not in f["key_candidates"]:
                        f["key_candidates"].append(cand)
                    self._drain_data(f, ts)
                else:
                    self.stats["short_key_frames"] += 1
            return
        if not f.get("key_verified"):
            self.stats["no_key_frames"] += 1
        if len(f["pending"]) < 1000:
            f["pending"].append((c2s, p["body"], ts))
        self._drain_data(f, ts)

    def _drain_data(self, f, ts):
        if not f["pending"]:
            return
        keys = []
        if f.get("key"):
            keys.append(f["key"])
        for k in f["key_candidates"]:
            if k not in keys:
                keys.append(k)
        if not keys:
            return
        if not f.get("key_verified"):
            found = None
            for c2s, body, _t in f["pending"]:
                if c2s:
                    continue
                for k in keys:
                    pl = D._decrypt_data(k, body)
                    if pl is None:
                        continue
                    pl = D._unpad(pl)
                    if len(pl) >= 10 and pl[4:6] == b"\x55\xaa":
                        found = (k, pl)
                        break
                if found:
                    break
            if not found:
                return
            f["key"] = found[0]
            f["key_verified"] = True
        key = f["key"]
        pending = f["pending"]
        f["pending"] = []
        for c2s, body, t in pending:
            plain = D._decrypt_data(key, body)
            if plain is None:
                continue
            plain = D._unpad(plain)
            if not c2s:
                if len(plain) < 10 or plain[4:6] != b"\x55\xaa":
                    self.stats["bad_key"] += 1
                    continue
                op = struct.unpack_from("!H", plain, 2)[0]
                pbody = plain[10:]
            else:
                if len(plain) < 8:
                    continue
                op = struct.unpack_from("!H", plain, 6)[0]
                pbody = plain[8:]
            self.stats["data_messages"] += 1
            self.opcode_counts[op] = self.opcode_counts.get(op, 0) + 1
            if not c2s:
                self._on_s2c(f, op, pbody, t)
            else:
                self._on_c2s(f, op, pbody, t)

    def _on_s2c(self, f, op, body, ts):
        try:
            self.battle.accept(op, body, ts)
        except Exception:
            pass
        if op == 0x0152:
            cfg, res = D._parse_enter_scene(body)
            if res:
                f["scene_cfg"], f["scene_res"] = cfg, res
                f["actors"].clear()
                f["left_actors"].clear()
        elif op == 0x015C:
            cfg, res = D._parse_teleport(body)
            if res:
                f["scene_cfg"], f["scene_res"] = cfg, res
                f["actors"].clear()
                f["left_actors"].clear()
            pos = parse_teleport_pos(body)
            if pos:
                f["player_pos"] = pos
        elif op == 0x014A:
            for a in D._parse_scene_snapshot(body):
                self._upsert(f, a, op, ts)
        elif op in (0x0413, 0x0414):
            for a in D._parse_actor_enter(body):
                self._upsert(f, a, op, ts)
            for aid in parse_actor_leave(body):
                old = f["actors"].pop(aid, None)
                if old is not None:
                    # 普通野生宠只下发约 80m AOI。离开 AOI 的实体保留最后已知位置
                    # 作为“历史/离线”记录，供 100-1000m 检索；换场景会清空。
                    try:
                        old = dict(old)
                        old["stale"] = True
                        old["left_at"] = time.time()
                        f["left_actors"][aid] = old
                    except Exception:
                        pass
            if op == 0x0414:
                for rec in parse_spatial_1044_records(body):
                    a = D._parse_actor(rec)
                    if a is not None:
                        self._upsert(f, a, op, ts)

    def _on_c2s(self, f, op, body, ts):
        if op == 0x0133:
            pos = parse_move_req(body)
            if pos:
                f["player_pos"] = pos

    def _upsert(self, f, a, op, ts):
        aid = a.get("actor_id", 0)
        if not aid and not a.get("cfg_id"):
            return
        ak = aid if aid else ("cfg", a.get("cfg_id"))
        old = f["actors"].get(ak)
        a = dict(a)
        a["session"] = f"{f['fid'][0]}:{f['fid'][1]}"
        a["scene_cfg"] = f["scene_cfg"]
        a["scene_res"] = f["scene_res"]
        a["source_opcode"] = op
        now = time.time()
        a["last_seen"] = now
        a["first_seen"] = old.get("first_seen", now) if old else now
        a["packet_ts"] = ts
        a["seen"] = (old.get("seen", 0) + 1) if old else 1
        pp = f.get("player_pos")
        d = None
        if pp and a.get("pos"):
            dx = a["pos"].get("x", 0) - pp.get("x", 0)
            dy = a["pos"].get("y", 0) - pp.get("y", 0)
            d = round(math.sqrt(dx * dx + dy * dy) / 100.0, 2)
        a["distance_m"] = d
        a = self.enr.enrich(a)
        f["actors"][ak] = a
        # 同一实体重新进入 AOI 时，移除历史“离线”记录
        f["left_actors"].pop(ak, None)
        if self.store is not None:
            try:
                self.store.upsert(a)
            except Exception as ex:
                self.store_error = f"{type(ex).__name__}: {ex}"
                self.store_errors += 1

    # ---- 输出 ----
    def state(self, max_age: float = 1800.0):
        with self._lock:
            now = time.time()
            actors = []
            players = []
            for f in self.flows.values():
                pp = f.get("player_pos")
                if pp:
                    players.append({"session": f"{f['fid'][0]}:{f['fid'][1]}", "pos": pp,
                                    "scene_cfg": f["scene_cfg"], "scene_res": f["scene_res"]})
                left = f.get("left_actors") or {}
                for k in list(left):
                    item = left[k]
                    gone_at = float(item.get("left_at") or item.get("last_seen") or now)
                    if now - gone_at > STALE_RETAIN_SECONDS:
                        left.pop(k, None)
                merged = list(f["actors"].values()) + list(left.values())
                for a in merged:
                    age = now - float(a.get("last_seen") or now)
                    if age > max_age:
                        continue
                    if a.get("stale"):
                        gone_at = float(a.get("left_at") or a.get("last_seen") or now)
                        if now - gone_at > STALE_RETAIN_SECONDS:
                            continue
                    item = dict(a)
                    item["seen_age"] = round(age, 1)
                    item["scene_cfg"] = f["scene_cfg"]
                    item["scene_res"] = f["scene_res"]
                    if pp and item.get("pos"):
                        dx = item["pos"].get("x", 0) - pp.get("x", 0)
                        dy = item["pos"].get("y", 0) - pp.get("y", 0)
                        item["distance_m"] = round(math.hypot(dx, dy) / 100.0, 2)
                    actors.append(item)
            actors.sort(key=lambda x: (x.get("distance_m") is None, x.get("distance_m") or 0.0))
            return {
                "ts": now,
                "stats": dict(self.stats),
                "store_error": self.store_error,
                "store_errors": self.store_errors,
                "opcode_counts": {str(k): v for k, v in sorted(self.opcode_counts.items())},
                "cmd_counts": {f"0x{k:04x}": v for k, v in sorted(self.cmd_counts.items())},
                "actors": actors,
                "players": players,
                "battle": self.battle.snapshot(now),
                "sessions": [{"session": f"{f['fid'][0]}:{f['fid'][1]}", "actors": len(f["actors"]),
                              "scene_res": f["scene_res"], "key": bool(f.get("key_verified")),
                              "key_candidates": len(f.get("key_candidates", [])),
                              "pending": len(f.get("pending", []))}
                             for f in self.flows.values()],
            }
