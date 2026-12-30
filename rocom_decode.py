"""洛克王国：世界 —— 离线读取抓包，解出场景里的野生精灵/龙棋士（声音与体型）。

协议与字段定义参考开源项目 whoisnian/rocom-parse + whoisnian/rocom-capture
（MIT）。实现要点：
  * TCP 重组后按 GCP 裸帧（magic 0x3366）切包；
  * 0x1002 ACK 的 header_extra[2:18] 是 16 字节 AES 会话密钥；
  * 0x4013 DATA 用 AES-128-CBC 解密（body[:16] 为 IV；否则全零 IV）；
  * 下行明文 [2:4]=opcode，[4:6]=0x55aa，[10:]=protobuf body；
  * 0x014a 进场景快照（field 7 other_actors）、0x0413/0x0414 的 actor_enter 里有
    ActorInfo.npc(11) → base(1) / npc_base(3) / npc_bonus_info(27)。

只读：不碰游戏进程，不写存档，只解析你给的 pcap/pcapng。
"""
from __future__ import annotations

import struct

PORT = 8195
MAGIC = b"\x33\x66"
FIXED_HDR = 21


# ---------------------------------------------------------------- pcap/pcapng
def _read_pcap(path: str):
    data = open(path, "rb").read()
    if len(data) < 4:
        return []
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return _read_pcapng(data)
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError(f"不是 pcap/pcapng 文件: {path}")
    if len(data) < 24:
        return []
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    out = []
    pos = 24
    while pos + 16 <= len(data):
        ts_sec, ts_sub, incl, orig = struct.unpack_from(endian + "IIII", data, pos)
        pos += 16
        if pos + incl > len(data):
            break
        out.append((linktype, data[pos:pos + incl], ts_sec + ts_sub / 1e6))
        pos += incl
    return out


def _read_pcapng(data: bytes):
    out = []
    pos = 0
    endian = "<"
    ifaces = []
    n = len(data)
    while pos + 12 <= n:
        if data[pos:pos + 4] == b"\x0a\x0d\x0d\x0a":
            bom = data[pos + 8:pos + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
        btype, blen = struct.unpack_from(endian + "II", data, pos)
        if blen < 12 or pos + blen > n:
            break
        body = data[pos + 8:pos + blen - 4]
        if btype == 1:  # IDB
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            ifaces.append(linktype)
        elif btype == 6:  # EPB
            if len(body) >= 20:
                iface, ts_hi, ts_lo, cap_len, orig_len = struct.unpack_from(endian + "IIIII", body, 0)
                pkt = body[20:20 + cap_len]
                ts = ((ts_hi << 32) | ts_lo) / 1e6
                lt = ifaces[iface] if iface < len(ifaces) else 1
                out.append((lt, pkt, ts))
        elif btype == 3:  # SPB
            if len(body) >= 4:
                orig_len = struct.unpack_from(endian + "I", body, 0)[0]
                pkt = body[4:4 + orig_len]
                lt = ifaces[0] if ifaces else 1
                out.append((lt, pkt, 0.0))
        pos += blen
    return out


# ---------------------------------------------------------------- L2 / IP / TCP
def _l3_payload(linktype: int, raw: bytes):
    if linktype == 1:  # Ethernet
        if len(raw) < 14:
            return None
        etype = struct.unpack_from("!H", raw, 12)[0]
        off = 14
        while etype in (0x8100, 0x88A8) and len(raw) >= off + 4:
            etype = struct.unpack_from("!H", raw, off + 2)[0]
            off += 4
        if etype != 0x0800 and etype != 0x86DD:
            return None
        return raw[off:]
    if linktype in (101, 12, 228, 229):  # raw IP
        return raw
    if linktype == 0:  # BSD loopback
        return raw[4:]
    if linktype == 113:  # Linux SLL
        return raw[16:]
    if linktype == 276:  # SLL2
        return raw[20:]
    if linktype == 108:  # OpenBSD loopback
        return raw[4:]
    return None


def _parse_ip(raw: bytes):
    if not raw:
        return None
    ver = raw[0] >> 4
    if ver == 4:
        if len(raw) < 20:
            return None
        ihl = (raw[0] & 0x0F) * 4
        total = struct.unpack_from("!H", raw, 2)[0]
        if ihl < 20 or total < ihl or total > len(raw):
            total = len(raw)
        if raw[9] != 6:  # not TCP
            return None
        frag = struct.unpack_from("!H", raw, 6)[0] & 0x1FFF
        if frag:
            return None
        return {"ver": 4, "src": raw[12:16], "dst": raw[16:20], "tcp": raw[ihl:total]}
    if ver == 6:
        if len(raw) < 40:
            return None
        nxt = raw[6]
        off = 40
        while nxt in (0, 43, 60):  # hop-by-hop / routing / destination options
            if off + 2 > len(raw):
                return None
            nxt = raw[off]
            off += (raw[off + 1] + 1) * 8
        if nxt != 6:
            return None
        plen = struct.unpack_from("!H", raw, 4)[0]
        end = min(len(raw), 40 + plen)
        return {"ver": 6, "src": raw[8:24], "dst": raw[24:40], "tcp": raw[off:end]}
    return None


def _parse_tcp(tcp: bytes):
    if not tcp or len(tcp) < 20:
        return None
    sport, dport = struct.unpack_from("!HH", tcp, 0)
    seq = struct.unpack_from("!I", tcp, 4)[0]
    doff = (tcp[12] >> 4) * 4
    if doff < 20 or doff > len(tcp):
        return None
    return sport, dport, seq, tcp[doff:], tcp[13]


# ---------------------------------------------------------------- TCP 重组
def _reassemble(segments):
    """segments: [(seq, payload, ts)] -> bytes, 去重、处理重传与乱序。"""
    if not segments:
        return b""
    segs = sorted(segments, key=lambda x: x[0])
    out = bytearray()
    pos = None
    for seq, payload, _ts in segs:
        if not payload:
            continue
        if pos is None:
            pos = seq
            out += payload
            pos += len(payload)
            continue
        if seq >= pos:
            if seq > pos:
                # 中间有缺口：照样拼接，GCP deframe 会按 magic 重新同步
                out += payload
            else:
                out += payload
            pos = seq + len(payload)
        else:
            end = seq + len(payload)
            if end <= pos:
                continue
            out += payload[pos - seq:]
            pos = end
    return bytes(out)


# ---------------------------------------------------------------- GCP
def _deframe(buf: bytes):
    pkts = []
    off = 0
    n = len(buf)
    while off + FIXED_HDR <= n:
        if buf[off:off + 2] != MAGIC:
            nxt = buf.find(MAGIC, off + 1)
            if nxt < 0:
                return pkts, b""
            off = nxt
            continue
        cmd = struct.unpack_from("!H", buf, off + 6)[0]
        seq = struct.unpack_from("!I", buf, off + 9)[0]
        hdr_len = struct.unpack_from("!I", buf, off + 13)[0]
        body_len = struct.unpack_from("!I", buf, off + 17)[0]
        if hdr_len < FIXED_HDR or hdr_len + body_len > 8 * 1024 * 1024:
            off += 2
            continue
        total = hdr_len + body_len
        if off + total > n:
            break
        extra = buf[off + FIXED_HDR:off + hdr_len]
        body = buf[off + hdr_len:off + total]
        pkts.append({"cmd": cmd, "seq": seq, "extra": extra, "body": body})
        off += total
    return pkts, buf[off:]


def _decrypt_data(key: bytes, body: bytes):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as ex:  # pragma: no cover
        raise RuntimeError("需要 cryptography：pip install cryptography") from ex
    if len(body) >= 32 and (len(body) - 16) % 16 == 0:
        iv, ct = body[:16], body[16:]
    elif len(body) >= 16 and len(body) % 16 == 0:
        iv, ct = b"\x00" * 16, body
    else:
        return None
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return d.update(ct) + d.finalize()


def _unpad(b: bytes) -> bytes:
    if b:
        p = b[-1]
        if 1 <= p <= 16 and b[-p:] == bytes([p]) * p:
            return b[:-p]
    return b


# ---------------------------------------------------------------- protobuf wire
def _read_varint(buf: bytes, i: int):
    res = 0
    shift = 0
    n = len(buf)
    while i < n:
        c = buf[i]
        i += 1
        res |= (c & 0x7F) << shift
        if not (c & 0x80):
            return res, i
        shift += 7
        if shift > 70:
            break
    raise ValueError("varint")


def _scan_fields(buf: bytes):
    i = 0
    n = len(buf)
    while i < n:
        try:
            tag, i = _read_varint(buf, i)
        except ValueError:
            break
        num = tag >> 3
        wt = tag & 7
        if num == 0:
            break
        if wt == 0:
            try:
                v, i = _read_varint(buf, i)
            except ValueError:
                break
            yield num, wt, v
        elif wt == 1:
            if i + 8 > n:
                break
            yield num, wt, buf[i:i + 8]
            i += 8
        elif wt == 2:
            try:
                ln, i = _read_varint(buf, i)
            except ValueError:
                break
            if i + ln > n:
                break
            yield num, wt, buf[i:i + ln]
            i += ln
        elif wt == 5:
            if i + 4 > n:
                break
            yield num, wt, buf[i:i + 4]
            i += 4
        else:
            break


def _submsg(buf: bytes, num: int):
    for n, wt, v in _scan_fields(buf):
        if n == num and wt == 2:
            return v
    return None


def _i32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


# ---------------------------------------------------------------- actor parsing
def _parse_actor(b: bytes):
    """ActorInfo → dict。对应 rocom-capture internal/scene/star.go parseActorInfo。"""
    npc = _submsg(b, 11)
    if npc is None:
        return None
    a = {
        "actor_id": 0, "actor_type": 0, "scene_actor_id": 0, "unique_id": 0,
        "cfg_id": 0, "refresh_id": 0, "height": 0, "weight": 0,
        "voice": 0, "mutation": 0, "glass_type": 0, "glass_value": 0,
        "lv": 0, "born_time": 0, "chess_emotion_id": 0, "chess_drop_dice": False,
        "pos": None,
    }
    base = _submsg(npc, 1)
    if base is not None:
        for n, wt, v in _scan_fields(base):
            if wt == 0:
                if n == 1:
                    a["actor_type"] = _i32(v)
                elif n == 2:
                    a["actor_id"] = v  # uint64
                    a["scene_actor_id"] = v
                elif n == 5:
                    a["born_time"] = _i32(v)
                elif n == 11:
                    a["lv"] = _i32(v)
        pt = _submsg(base, 8)
        if pt is not None:
            pos = _submsg(pt, 1)
            if pos is not None:
                p = {}
                for n, wt, v in _scan_fields(pos):
                    if wt == 0:
                        if n == 1:
                            p["x"] = _i32(v)
                        elif n == 2:
                            p["y"] = _i32(v)
                        elif n == 3:
                            p["z"] = _i32(v)
                if p:
                    a["pos"] = p
    nb = _submsg(npc, 3)
    if nb is not None:
        for n, wt, v in _scan_fields(nb):
            if n == 30 and wt == 2:
                for n2, wt2, gv in _scan_fields(v):
                    if wt2 == 0:
                        if n2 == 1:
                            a["glass_type"] = _i32(gv)
                        elif n2 == 2:
                            a["glass_value"] = _i32(gv)
                continue
            if wt != 0:
                continue
            if n == 1:
                a["cfg_id"] = _i32(v)
            elif n == 10:
                a["refresh_id"] = _i32(v)
            elif n == 17:
                a["unique_id"] = v
            elif n == 11:
                a["height"] = _i32(v)
            elif n == 12:
                a["weight"] = _i32(v)
            elif n == 14:
                a["mutation"] = _i32(v)
            elif n == 31:
                a["voice"] = _i32(v)
    bonus = _submsg(npc, 27)
    if bonus is not None:
        for n, wt, v in _scan_fields(bonus):
            if wt != 0:
                continue
            if n == 2:
                a["chess_emotion_id"] = _i32(v)
            elif n == 3:
                a["chess_drop_dice"] = v != 0

    m = a["mutation"]
    a["shiny"] = bool(m & 1)
    a["polluted"] = bool(m & (2 | 4 | 32 | 128))
    a["colorful"] = a["glass_type"] != 0
    a["is_wild_pet"] = a["height"] > 0 and a["weight"] > 0
    a["is_chess"] = a["cfg_id"] == 29401 or a["chess_emotion_id"] != 0
    a["is_big_chess"] = a["is_chess"] and a["chess_emotion_id"] != 0 and a["chess_drop_dice"]
    return a


def _parse_scene_snapshot(body: bytes):
    out = []
    for n, wt, v in _scan_fields(body):
        if n == 7 and wt == 2:
            a = _parse_actor(v)
            if a is not None:
                out.append(a)
    return out


def _parse_actor_enter(body: bytes):
    out = []
    for n1, wt1, acts in _scan_fields(body):
        if n1 != 1 or wt1 != 2:
            continue
        for n2, wt2, enter in _scan_fields(acts):
            if n2 != 1 or wt2 != 2:
                continue
            for n3, wt3, actor in _scan_fields(enter):
                if n3 != 1 or wt3 != 2:
                    continue
                a = _parse_actor(actor)
                if a is not None:
                    out.append(a)
    return out


def _parse_enter_scene(body: bytes):
    cfg = res = 0
    for n, wt, v in _scan_fields(body):
        if wt == 0:
            if n == 2:
                cfg = v
            elif n == 3:
                res = v
    return cfg, res


def _parse_teleport(body: bytes):
    cfg = res = 0
    for n, wt, v in _scan_fields(body):
        if wt == 0:
            if n == 11:
                cfg = v
            elif n == 12:
                res = v
    return cfg, res


# ---------------------------------------------------------------- 主分析入口
def analyze_pcap_files(paths, port: int = PORT):
    packets = []
    for p in paths:
        packets.extend(_read_pcap(p))
    flows = {}
    for linktype, raw, ts in packets:
        ip_raw = _l3_payload(linktype, raw)
        if not ip_raw:
            continue
        ip = _parse_ip(ip_raw)
        if not ip:
            continue
        t = _parse_tcp(ip["tcp"])
        if not t:
            continue
        sport, dport, seq, payload, flags = t
        if sport != port and dport != port:
            continue
        if sport == port and dport == port:
            continue
        c2s = dport == port
        if c2s:
            fid = (ip["src"].hex(), sport, ip["dst"].hex(), port)
        else:
            fid = (ip["dst"].hex(), dport, ip["src"].hex(), port)
        f = flows.setdefault(fid, {"c2s": [], "s2c": []})
        if payload:
            f["c2s" if c2s else "s2c"].append((seq, payload, ts))

    stats = {"packets": len(packets), "gcp_frames": 0, "data_messages": 0,
             "ack_keys": 0, "bad_key": 0, "sessions": 0}
    actors = {}
    sessions = []
    for fid, f in flows.items():
        s2c_pkts, _ = _deframe(_reassemble(f["s2c"]))
        c2s_pkts, _ = _deframe(_reassemble(f["c2s"]))
        stats["gcp_frames"] += len(s2c_pkts) + len(c2s_pkts)
        key = None
        for p in s2c_pkts + c2s_pkts:
            if p["cmd"] == 0x1002 and len(p["extra"]) >= 18:
                key = p["extra"][2:18]
                break
        stats["sessions"] += 1
        if key is None:
            sessions.append({"flow": list(fid), "messages": 0, "decoded": False})
            continue
        stats["ack_keys"] += 1
        scene = {"cfg": 0, "res": 0}
        count = 0
        for direction, p in [(0, p) for p in c2s_pkts] + [(1, p) for p in s2c_pkts]:
            if p["cmd"] != 0x4013:
                continue
            plain = _decrypt_data(key, p["body"])
            if plain is None:
                continue
            plain = _unpad(plain)
            if direction == 1:
                if len(plain) < 10 or plain[4:6] != b"\x55\xaa":
                    stats["bad_key"] += 1
                    continue
                op = struct.unpack_from("!H", plain, 2)[0]
                body = plain[10:]
            else:
                if len(plain) < 8:
                    continue
                op = struct.unpack_from("!H", plain, 6)[0]
                body = plain[8:]
            count += 1
            stats["data_messages"] += 1
            if direction != 1:
                continue
            actors_found = []
            if op == 0x0152:
                cfg, res = _parse_enter_scene(body)
                scene = {"cfg": cfg, "res": res}
            elif op == 0x015C:
                cfg, res = _parse_teleport(body)
                scene = {"cfg": cfg, "res": res}
            elif op == 0x014A:
                actors_found = _parse_scene_snapshot(body)
            elif op in (0x0413, 0x0414):
                actors_found = _parse_actor_enter(body)
            for a in actors_found:
                if not a["actor_id"] and not a["cfg_id"]:
                    continue
                ak = (fid, a["actor_id"] if a["actor_id"] else ("cfg", a["cfg_id"]))
                a["scene_cfg"] = scene["cfg"]
                a["scene_res"] = scene["res"]
                a["session"] = f"{fid[0]}:{fid[1]}"
                if ak in actors:
                    old = actors[ak]
                    old.update({k: v for k, v in a.items() if v not in (0, None, False, "")})
                    old["seen"] = old.get("seen", 0) + 1
                else:
                    a["seen"] = 1
                    actors[ak] = a
        sessions.append({"flow": list(fid), "messages": count, "decoded": True})

    actor_list = sorted(actors.values(), key=lambda a: (not a["is_wild_pet"], a["cfg_id"], a["actor_id"]))
    wild = [a for a in actor_list if a["is_wild_pet"]]
    chess = [a for a in actor_list if a["is_chess"]]
    voice_max = [a for a in wild if a["voice"] >= 100]
    voice_min = [a for a in wild if a["voice"] <= -100]
    summary = {
        "packets": stats["packets"],
        "sessions": stats["sessions"],
        "decoded_sessions": sum(1 for s in sessions if s["decoded"]),
        "gcp_frames": stats["gcp_frames"],
        "data_messages": stats["data_messages"],
        "total_actors": len(actor_list),
        "wild_pets": len(wild),
        "wild_voice_max": len(voice_max),
        "wild_voice_min": len(voice_min),
        "wild_shiny": sum(1 for a in wild if a["shiny"]),
        "chess": len(chess),
        "big_chess": sum(1 for a in chess if a["is_big_chess"]),
    }
    return {"stats": stats, "summary": summary, "actors": actor_list, "sessions": sessions}
