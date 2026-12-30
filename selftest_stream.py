"""StreamEngine 自检：合成 GCP/TCP 数据，验证解析、表格补全、距离、actor_leave、SQLite。"""
from __future__ import annotations

import os
import socket
import struct
import sys
import tempfile
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rocom_decode as D  # noqa: E402
from roco_engine import StreamEngine, Store, Enricher  # noqa: E402

KEY = bytes(range(16))


# ---------- protobuf ----------
def _varint(n: int) -> bytes:
    if n < 0:
        n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def fv(num, v):
    return _varint((num << 3) | 0) + _varint(v)


def fb(num, b):
    return _varint((num << 3) | 2) + _varint(len(b)) + b


def actor(aid, cfg, height=0, weight=0, voice=0, mutation=0, lv=40, glass=None,
          emotion=0, drop=0, pos=(0, 0, 0)):
    base = fv(2, aid) + fv(5, 1730000000 + aid) + fv(11, lv)
    base += fb(8, fb(1, fv(1, pos[0]) + fv(2, pos[1]) + fv(3, pos[2])))
    nb = fv(1, cfg) + fv(11, height) + fv(12, weight) + fv(14, mutation)
    if voice:
        nb += fv(31, voice)
    if glass:
        nb += fb(30, fv(1, glass[0]) + fv(2, glass[1]))
    npc = fb(1, base) + fb(3, nb)
    if emotion or drop:
        npc += fb(27, fv(2, emotion) + fv(3, 1 if drop else 0))
    return fb(11, npc)


def pack_gcp(cmd, seq, flag, extra, body):
    hdr_len = 21 + len(extra)
    return (b"\x33\x66" + struct.pack("!HHHBI", 0x000B, 0x000B, cmd, flag, seq)
            + struct.pack("!II", hdr_len, len(body)) + extra + body)


def enc(plain):
    pad = 16 - len(plain) % 16
    plain += bytes([pad]) * pad
    iv = bytes([0x22]) * 16
    e = Cipher(algorithms.AES(KEY), modes.CBC(iv)).encryptor()
    return iv + e.update(plain) + e.finalize()


def s2c_frame(op, seq, pb):
    plain = b"\x00\x00" + struct.pack("!H", op) + b"\x55\xaa" + struct.pack("!I", seq) + pb
    return pack_gcp(0x4013, seq, 0x01, b"", enc(plain))


def c2s_frame(op, seq, body):
    plain = b"\x00" * 6 + struct.pack("!H", op) + body
    return pack_gcp(0x4013, seq, 0x00, b"", enc(plain))


def eth(src_ip, dst_ip, sport, dport, seq, payload):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, 0x18, 65535, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0,
                     socket.inet_aton(src_ip), socket.inet_aton(dst_ip)) + tcp
    return b"\x00" * 12 + struct.pack("!H", 0x0800) + ip


def block(btype, body):
    if len(body) % 4:
        body += b"\x00" * (4 - len(body) % 4)
    total = 12 + len(body)
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


def write_pcapng(path, packets):
    out = [block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)),
           block(1, struct.pack("<HHI", 1, 0, 65535))]
    for i, p in enumerate(packets):
        ts = 1_700_000_000_000_000 + i * 1000
        body = struct.pack("<IIIII", 0, (ts >> 32) & 0xFFFFFFFF, ts & 0xFFFFFFFF, len(p), len(p)) + p
        out.append(block(6, body))
    open(path, "wb").write(b"".join(out))


def build_frames():
    ack = pack_gcp(0x1002, 1, 0x01, b"\x00\x00" + KEY, b"")
    enter = s2c_frame(0x0152, 2, fv(2, 10003) + fv(3, 10003))
    snap = (fb(7, actor(301, 10014, 70, 4300, 100, 1, 10, pos=(10500, 0, 0)))
            + fb(7, actor(302, 710999, 175, 55000, -100, 0, 38, pos=(10000, 5000, 0)))
            + fb(7, actor(303, 29401, emotion=5, drop=1, lv=41, pos=(10200, 0, 0))))
    snapshot = s2c_frame(0x014A, 3, snap)
    enter_act = s2c_frame(0x0414, 4, fb(1, fb(1, fb(1, actor(304, 10014, 60, 4000, 0, 0, 9, pos=(10000, 0, 0))))))
    # actor_leave: acts(1) -> actor_leave(2) -> actor_ids(1) repeated
    leave = s2c_frame(0x0414, 5, fb(1, fb(2, fv(1, 302))))
    # c2s move: 6-byte subheader + pb + tsf4g trailer
    pos = fv(1, 10000) + fv(2, 0) + fv(3, 0)
    move_pb = fv(1, 1730000123) + fb(2, pos) + fb(3, fv(1, 0) + fv(2, 0) + fv(3, 0)) + fv(6, 1) + fv(17, 10003)
    move_body = b"\x01\x00\x00\x00\x00\x00" + move_pb + b"tsf4g"
    move = c2s_frame(0x0133, 7, move_body)
    return ack, enter, snapshot, enter_act, leave, move


def run():
    ack, enter, snapshot, enter_act, leave, move = build_frames()
    db = os.path.join(tempfile.gettempdir(), "roco_selftest.db")
    try:
        os.remove(db)
    except OSError:
        pass
    store = Store(db)
    eng = StreamEngine(store=store)

    # 直接按 TCP 段喂
    sseq = 1000
    for fr in (ack, enter, snapshot, enter_act, leave):
        eng._handle_tcp("10.0.0.1", "10.0.0.2", 8195, 50000, sseq, fr, 1.0)
        sseq += len(fr)
    eng._handle_tcp("10.0.0.2", "10.0.0.1", 50000, 8195, 2000, move, 2.0)

    st = eng.state()
    acts = {a["actor_id"]: a for a in st["actors"]}
    errs = []
    # 302 已 actor_leave，但作为“历史最后位置”保留（供 100-1000m 检索）
    if set(acts) != {301, 302, 303, 304}:
        errs.append(f"actor set wrong: {sorted(acts)}")
    if not acts.get(302, {}).get("stale"):
        errs.append("302 leave should be kept as stale history")
    a = acts.get(301, {})
    if a.get("name") != "喵喵":
        errs.append(f"301 name={a.get('name')}")
    if abs((a.get("height_pct") or 0) - (70 - 53) / (75 - 53) * 100) > 0.01:
        errs.append(f"301 height_pct={a.get('height_pct')}")
    if abs((a.get("weight_pct") or 0) - (4300 - 3620) / (4600 - 3620) * 100) > 0.01:
        errs.append(f"301 weight_pct={a.get('weight_pct')}")
    if a.get("voice_label") != "婉转声":
        errs.append(f"301 voice_label={a.get('voice_label')}")
    if abs((a.get("distance_m") or -1) - 5.0) > 0.01:
        errs.append(f"301 distance={a.get('distance_m')}")
    if not acts.get(303, {}).get("is_big_chess"):
        errs.append("303 big chess not detected")
    if acts.get(304, {}).get("distance_m") != 0.0:
        errs.append(f"304 distance={acts.get(304, {}).get('distance_m')}")
    hist = store.recent(50)
    if len(hist) < 4:
        errs.append(f"history rows={len(hist)}")

    # 再走一遍 pcapng → process_packet 路径
    pkts = []
    sseq, cseq = 3000, 4000
    p = eth("10.0.0.1", "10.0.0.2", 8195, 50000, sseq, ack); pkts.append(p); sseq += len(ack)
    for fr in (enter, snapshot, enter_act, leave):
        pkts.append(eth("10.0.0.1", "10.0.0.2", 8195, 50000, sseq, fr)); sseq += len(fr)
    pkts.append(eth("10.0.0.2", "10.0.0.1", 50000, 8195, cseq, move))
    pcap = os.path.join(tempfile.gettempdir(), "roco_selftest.pcapng")
    write_pcapng(pcap, pkts)
    eng2 = StreamEngine()
    n = 0
    for linktype, raw, ts in D._read_pcap(pcap):
        n += 1
        eng2.process_packet(linktype, raw, ts)
    st2 = eng2.state()
    if len(st2["actors"]) != 4 or n != len(pkts):
        errs.append(f"pcap path failed: packets={n} actors={len(st2['actors'])}")

    # 离开 AOI 的 [历史] 条目 15 秒后应从实时状态和缓存中移除
    for f in eng.flows.values():
        for item in f.get("left_actors", {}).values():
            item["left_at"] = time.time() - 16.0
    st_ttl = eng.state()
    if any(a.get("actor_id") == 302 for a in st_ttl["actors"]):
        errs.append("stale actor not removed after 15s")
    left_left = sum(len(f.get("left_actors", {})) for f in eng.flows.values())
    if left_left:
        errs.append(f"stale cache not pruned: {left_left}")

    if errs:
        print("SELFTEST FAILED:", errs)
        return 1
    print("SELFTEST OK: actors", sorted(acts), "| message", st["stats"]["data_messages"],
          "| sessions", st["stats"]["sessions"], "| history rows", len(hist))
    print("  sample pcapng:", pcap)
    return 0


if __name__ == "__main__":
    sys.exit(run())
