#!/usr/bin/env python3
"""洛克王国：世界 · PC 附近精灵检测（声音 / 体型）

同款思路（对齐 roco.apk）：
  * Npcap（scapy）抓本机 TCP 8195；
  * Python 里做 TCP 重组 → GCP 分帧 → ACK 取 AES 密钥 → AES-CBC 解密 → protobuf；
  * 解析 0x014a 场景快照、0x0413/0x0414 actor_enter/leave、0x0133 玩家坐标；
  * 用 APK 内置的 species_names / npc_to_form / creature_size_ranges 表补名字、
    形态与身高体重百分位；
  * SQLite 存观察记录；本地网页看实时列表与历史；可选置顶悬浮窗。

用法：
  python app.py                       # 起本地网页（在网页里点“开始抓包”）
  python app.py --live --iface "\\Device\\NPF_{...}"
  python app.py --replay capture.pcapng
  python app.py --list-ifaces
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RESOURCE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
HERE = RESOURCE_DIR
# 打包成 exe 后：网页/数据表在 _MEIPASS，数据库/悬浮球位置保存到 exe 所在目录
STATE_DIR = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else RESOURCE_DIR
sys.path.insert(0, HERE)
import rocom_decode as D  # noqa: E402
from roco_engine import StreamEngine, Store  # noqa: E402

WEB_INDEX = os.path.join(HERE, "web", "index.html")
RANGE_OPTIONS = tuple(range(100, 1001, 100))


def _say(*a, **kw):
    """窗口化 exe 没有控制台，打印失败也不能影响启动。"""
    try:
        print(*a, **kw)
    except Exception:
        pass


def _win_no_activate(win):
    """Windows：给悬浮窗加 WS_EX_NOACTIVATE，点击/自动弹出时不抢游戏焦点。"""
    if os.name != "nt":
        return
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
        user32.GetAncestor.restype = wintypes.HWND
        user32.GetParent.argtypes = [wintypes.HWND]
        user32.GetParent.restype = wintypes.HWND
        user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
        user32.GetWindowLongW.restype = ctypes.c_long
        user32.SetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_long]
        user32.SetWindowLongW.restype = ctypes.c_long
        win.update_idletasks()
        base = win.winfo_id()
        targets = {base, user32.GetParent(base), user32.GetAncestor(base, 2)}
        GWL_EXSTYLE = -20
        WS_EX_NOACTIVATE = 0x08000000
        WS_EX_TOOLWINDOW = 0x00000080
        for hwnd in targets:
            if not hwnd:
                continue
            ex = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            user32.SetWindowLongW(hwnd, GWL_EXSTYLE, ex | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW)
    except Exception:
        pass


# ---------------------------------------------------------------- 网卡
def list_interfaces():
    try:
        from scapy.arch.windows import get_windows_if_list
        from scapy.all import get_if_list
    except Exception:
        return []
    devs = {d.upper(): d for d in get_if_list()}
    out = []
    for w in get_windows_if_list():
        guid = (w.get("guid") or "").strip()
        if not guid:
            continue
        dev = r"\Device\NPF_" + guid
        real = devs.get(dev.upper())
        if not real:
            continue
        name = w.get("name") or ""
        desc = w.get("description") or ""
        if "Loopback" in desc or "Loopback" in name:
            continue
        out.append({"id": real, "name": name, "description": desc, "ips": w.get("ips") or []})
    rec = None
    for x in out:
        if any("." in ip and not ip.startswith("169.254.") for ip in x["ips"]):
            rec = x["id"]
            break
    if rec is None and out:
        rec = out[0]["id"]
    for x in out:
        x["recommended"] = x["id"] == rec
    return out


# ---------------------------------------------------------------- 应用状态
class App:
    def __init__(self, port: int, bind: str, db_path: str, replay_files=None, seed_keys=None):
        self.port = port
        self.bind = bind
        self.store = Store(db_path)
        self.engine = StreamEngine(store=self.store, seed_keys=seed_keys)
        self._cap_lock = threading.Lock()
        self.sniffer = None
        self.sniffer_iface = None
        self.capture_error = None
        self.range_m = 100
        self.replay = {"files": [], "done": True, "packets": 0}
        if replay_files:
            self.replay = {"files": list(replay_files), "done": False, "packets": 0}
            threading.Thread(target=self._replay_worker, args=(list(replay_files),), daemon=True).start()

    def _replay_worker(self, files):
        n = 0
        for f in files:
            try:
                for linktype, raw, ts in D._read_pcap(f):
                    n += 1
                    self.engine.process_packet(linktype, raw, ts)
            except Exception as ex:
                self.capture_error = f"回放 {f} 失败: {ex}"
        self.replay = {"files": files, "done": True, "packets": n}

    def start_live(self, iface=None):
        with self._cap_lock:
            if self.sniffer is not None:
                return False, "已经在抓包"
            try:
                from scapy.all import AsyncSniffer
                kw = dict(prn=self.engine.on_scapy, store=False, filter="tcp port 8195")
                if iface:
                    kw["iface"] = iface
                sn = AsyncSniffer(**kw)
                sn.start()
                self.sniffer = sn
                self.sniffer_iface = iface
                self.capture_error = None
                return True, "已开始抓包（TCP 8195）"
            except Exception as ex:
                self.capture_error = str(ex)
                return False, str(ex)

    def stop_live(self):
        with self._cap_lock:
            if self.sniffer is None:
                return False, "当前没有在抓包"
            try:
                self.sniffer.stop()
            except Exception:
                pass
            self.sniffer = None
            self.sniffer_iface = None
            return True, "已停止抓包"

    def set_range(self, value):
        """设置检索范围（网页与悬浮球共用的服务端状态）。"""
        try:
            radius = int(value)
        except Exception:
            return False, "检索范围必须是 100-1000m 的整百数值"
        if radius not in RANGE_OPTIONS:
            return False, "检索范围只支持 100m 到 1000m，每 100m 一档"
        self.range_m = radius
        return True, ""

    def status(self):
        st = self.engine.state()
        st["range_m"] = self.range_m
        st["capture"] = {"running": self.sniffer is not None, "iface": self.sniffer_iface,
                         "error": self.capture_error}
        st["replay"] = self.replay
        return st


# ---------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    app: App = None  # 由 main 注入

    def log_message(self, *a):
        pass

    def _send(self, code, body: bytes, ctype="application/json; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def _read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            try:
                data = open(WEB_INDEX, "rb").read()
                return self._send(200, data, "text/html; charset=utf-8")
            except Exception as ex:
                return self._send(500, f"缺少 web/index.html: {ex}".encode("utf-8"), "text/plain; charset=utf-8")
        if path == "/api/state":
            return self._json(200, self.app.status())
        if path == "/api/interfaces":
            return self._json(200, {"interfaces": list_interfaces()})
        if path == "/api/history":
            qs = self.path.split("?", 1)[-1]
            limit = 300
            for part in qs.split("&"):
                if part.startswith("limit="):
                    try:
                        limit = int(part.split("=", 1)[1])
                    except Exception:
                        pass
            return self._json(200, {"rows": self.app.store.recent(limit)})
        if path == "/api/history.csv":
            rows = self.app.store.recent(2000)
            cols = list(rows[0].keys()) if rows else []
            buf = io.StringIO()
            w = csv.DictWriter(buf, fieldnames=cols)
            w.writeheader()
            for r in rows:
                w.writerow(r)
            return self._send(200, buf.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8",
                              {"Content-Disposition": "attachment; filename=roco_creatures.csv"})
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        body = self._read_body()
        if path == "/api/capture/start":
            ok, msg = self.app.start_live(body.get("iface"))
            return self._json(200, {"ok": ok, "message": msg})
        if path == "/api/capture/stop":
            ok, msg = self.app.stop_live()
            return self._json(200, {"ok": ok, "message": msg})
        if path == "/api/range":
            ok, msg = self.app.set_range(body.get("range_m", body.get("radius")))
            return self._json(200, {"ok": ok, "message": msg, "range_m": self.app.range_m})
        if path == "/api/history/clear":
            self.app.store.clear()
            return self._json(200, {"ok": True})
        return self._json(404, {"error": "not found"})


# ---------------------------------------------------------------- 悬浮球 + 面板
def run_overlay(app: App):
    import tkinter as tk
    import tkinter.ttk as ttk
    BALL = 74
    MAGIC = "#010203"
    BG = "#10141c"
    PANEL_W = 470
    root = tk.Tk()
    root.title("roco ball")
    root.overrideredirect(True)
    root.attributes("-topmost", True)
    try:
        root.attributes("-transparentcolor", MAGIC)
    except Exception:
        pass
    root.configure(bg=MAGIC)
    sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
    pos_file = os.path.join(STATE_DIR, "data", "overlay_pos.json")
    bx, by = sw - BALL - 24, 90
    try:
        p = json.load(open(pos_file, encoding="utf-8"))
        bx, by = int(p["x"]), int(p["y"])
        bx = max(0, min(bx, sw - BALL))
        by = max(0, min(by, sh - BALL))
    except Exception:
        pass
    root.geometry(f"{BALL}x{BALL}+{bx}+{by}")

    cv = tk.Canvas(root, width=BALL, height=BALL, bg=MAGIC, highlightthickness=0)
    cv.pack()
    # 阴影 + 外发光层 + 球体 + 内圈 + 高光弧
    shadow = cv.create_oval(7, 10, BALL - 1, BALL + 2, fill="#04070c", outline="")
    glow = cv.create_oval(2, 2, BALL - 2, BALL - 2, fill="#0d1522", outline="#22334d", width=1)
    oval = cv.create_oval(5, 5, BALL - 5, BALL - 5, fill="#1a2638", outline="#5aa9ff", width=3)
    inner = cv.create_oval(10, 10, BALL - 10, BALL - 10, fill="#121b29", outline="#2c3d58", width=1)
    arc = cv.create_arc(13, 13, BALL - 13, BALL - 13, start=108, extent=68, style="arc",
                        outline="#8cc8ff", width=2)
    medal_badge = cv.create_oval(1, 1, 23, 23, fill="#ffd166", outline="#fff1c1", width=1, state="hidden")
    medal_star = cv.create_text(12, 11, text="★", fill="#4a3200",
                                font=("Segoe UI", 10, "bold"), state="hidden")
    dot = cv.create_oval(BALL - 19, 6, BALL - 9, 16, fill="", outline="", width=0)
    count_txt = cv.create_text(BALL / 2, BALL / 2 - 5, text="0", fill="#f2f6ff",
                               font=("Segoe UI", 19, "bold"))
    sub_txt = cv.create_text(BALL / 2, BALL / 2 + 18, text="附近", fill="#9aa8bd",
                             font=("Microsoft YaHei", 8))

    # 面板窗口（独立 Toplevel，不透明）
    panel = tk.Toplevel(root)
    panel.overrideredirect(True)
    panel.attributes("-topmost", True)
    panel.configure(bg=BG)
    panel.withdraw()
    _win_no_activate(root)
    _win_no_activate(panel)
    outer = tk.Frame(panel, bg=BG, highlightbackground="#2b3a52", highlightthickness=1)
    outer.pack(fill="both", expand=True)
    header = tk.Frame(outer, bg=BG)
    header.pack(fill="x", padx=8, pady=(6, 3))
    tk.Label(header, text="附近精灵 / 龙棋士", bg=BG, fg="#e6edf7",
             font=("Microsoft YaHei", 10, "bold")).pack(side="left")

    toast_ref = {"until": 0.0, "text": ""}
    selected_ref = {"key": None}
    sel_copy_ref = {"name": "", "text": ""}

    def page_url():
        return f"http://{app.bind}:{app.port}/"

    def toast(text, secs=4.0):
        toast_ref["text"] = text
        toast_ref["until"] = time.time() + secs

    def open_page():
        url = page_url()
        ok = False
        try:
            if os.name == "nt":
                os.startfile(url)
                ok = True
            else:
                ok = bool(webbrowser.open(url))
        except Exception:
            try:
                ok = bool(webbrowser.open(url))
            except Exception:
                ok = False
        if ok:
            toast(f"已用浏览器打开 {url}（若被游戏挡住请 Alt+Tab）")
        else:
            toast(f"打开浏览器失败，请手动访问 {url}", 8)

    def copy_url():
        url = page_url()
        try:
            root.clipboard_clear()
            root.clipboard_append(url)
            root.update()
            toast(f"已复制网址 {url}")
        except Exception as ex:
            toast(f"复制失败: {ex}", 6)

    def copy_selected():
        if not sel_copy_ref["text"]:
            toast("先在列表里点选一只精灵 / 龙骑士", 3)
            return
        try:
            root.clipboard_clear()
            root.clipboard_append(sel_copy_ref["text"])
            root.update()
            toast(f"已复制 {sel_copy_ref['name']} 的数据", 3)
        except Exception as ex:
            toast(f"复制失败: {ex}", 5)

    btn_page = tk.Button(header, text="网页", bg="#1b2330", fg="#e6edf7", bd=0, padx=6, pady=1,
                         font=("Microsoft YaHei", 8), activebackground="#243248", activeforeground="#5aa9ff",
                         command=open_page)
    btn_page.pack(side="right", padx=(4, 0))
    btn_copy = tk.Button(header, text="复制网址", bg="#1b2330", fg="#8b98ad", bd=0, padx=6, pady=1,
                         font=("Microsoft YaHei", 8), activebackground="#243248", activeforeground="#5aa9ff",
                         command=copy_url)
    btn_copy.pack(side="right", padx=(4, 0))
    btn_copy_sel = tk.Button(header, text="复制已选", bg="#1b2330", fg="#8b98ad", bd=0, padx=6, pady=1,
                             font=("Microsoft YaHei", 8), activebackground="#243248", activeforeground="#5aa9ff",
                             command=copy_selected)
    btn_copy_sel.pack(side="right", padx=(4, 0))
    panel_ref = {"visible": False}

    def toggle_panel():
        panel_ref["visible"] = not panel_ref["visible"]
        if panel_ref["visible"]:
            panel.deiconify()
            panel.lift()
            _win_no_activate(panel)
            place_panel()
            refresh(False)
        else:
            panel.withdraw()

    btn_close = tk.Button(header, text="×", bg="#1b2330", fg="#e6edf7", bd=0, padx=7, pady=1,
                          font=("Microsoft YaHei", 9), activebackground="#243248", activeforeground="#ff5c7a",
                          command=toggle_panel)
    btn_close.pack(side="right")

    cap_state = {"busy": False}

    def toggle_capture():
        if cap_state["busy"]:
            return
        cap_state["busy"] = True
        try:
            if app.sniffer is not None:
                app.stop_live()
            else:
                ifs = list_interfaces()
                rec = next((x for x in ifs if x.get("recommended")), None)
                iface = app.sniffer_iface or (rec["id"] if rec else None)
                app.start_live(iface)
        finally:
            cap_state["busy"] = False
            refresh(False)

    btn_cap = tk.Button(header, text="开始抓包", bg="#1b2330", fg="#5aa9ff", bd=0, padx=6, pady=1,
                        font=("Microsoft YaHei", 8), activebackground="#243248", activeforeground="#5aa9ff",
                        command=toggle_capture)
    btn_cap.pack(side="right", padx=(0, 4))

    note_lbl = tk.Label(outer, text="", bg=BG, fg="#ff5c7a", font=("Microsoft YaHei", 8),
                        anchor="w", justify="left", wraplength=PANEL_W - 20)
    note_lbl.pack(fill="x", padx=8)
    range_bar = tk.Frame(outer, bg=BG)
    range_bar.pack(fill="x", padx=8, pady=(0, 2))
    tk.Label(range_bar, text="检索范围", bg=BG, fg="#8b98ad",
             font=("Microsoft YaHei", 8)).pack(side="left")
    range_var = tk.StringVar(value=f"{app.range_m}m")
    range_box = ttk.Combobox(range_bar, textvariable=range_var, width=6, state="readonly",
                             values=[f"{x}m" for x in range(100, 1001, 100)],
                             font=("Microsoft YaHei", 8))
    range_box.pack(side="left", padx=(4, 0))

    def on_range(_e=None):
        try:
            value = int(str(range_var.get()).rstrip("m"))
        except Exception:
            value = app.range_m
        ok, msg = app.set_range(value)
        if not ok:
            range_var.set(f"{app.range_m}m")
            toast(msg, 4)
        else:
            toast(f"检索范围 {app.range_m}m（网页同步）", 2)
        refresh(False)

    range_box.bind("<<ComboboxSelected>>", on_range)
    tk.Label(range_bar, text="（离开 AOI 后仅保留 15 秒历史位置）", bg=BG, fg="#5a6577",
             font=("Microsoft YaHei", 7)).pack(side="left", padx=(6, 0))
    body = tk.Frame(outer, bg=BG)
    body.pack(fill="both", expand=True, padx=8, pady=(2, 4))
    footer = tk.Label(outer, text="", bg=BG, fg="#8b98ad", font=("Microsoft YaHei", 8),
                      anchor="w", justify="left", wraplength=PANEL_W - 20)
    footer.pack(fill="x", padx=8, pady=(0, 6))

    def place_panel():
        if not panel_ref["visible"]:
            return
        panel.update_idletasks()
        h = panel.winfo_reqheight() or 120
        h = min(h, sh - 16)
        rx, ry = root.winfo_x(), root.winfo_y()
        x = rx - PANEL_W - 8
        if x < 6:
            x = rx + BALL + 8
        if x + PANEL_W > sw - 6:
            x = sw - PANEL_W - 6
        if x < 6:
            x = 6
        y = max(6, min(ry, sh - h - 6))
        panel.geometry(f"{PANEL_W}x{h}+{x}+{y}")

    # 拖动 + 单击切换面板
    drag = {"x": 0, "y": 0, "sx": 0, "sy": 0, "moved": False}

    def save_pos():
        try:
            os.makedirs(os.path.dirname(pos_file), exist_ok=True)
            json.dump({"x": root.winfo_x(), "y": root.winfo_y()}, open(pos_file, "w", encoding="utf-8"))
        except Exception:
            pass

    def press(e):
        drag["x"], drag["y"] = e.x, e.y
        drag["sx"], drag["sy"] = root.winfo_x(), root.winfo_y()
        drag["moved"] = False

    def motion(e):
        dx, dy = e.x - drag["x"], e.y - drag["y"]
        if abs(dx) + abs(dy) > 3:
            drag["moved"] = True
        nx, ny = drag["sx"] + dx, drag["sy"] + dy
        nx = max(0, min(nx, sw - BALL))
        ny = max(0, min(ny, sh - BALL))
        root.geometry(f"+{nx}+{ny}")
        if drag["moved"]:
            place_panel()

    def release(e):
        if not drag["moved"]:
            toggle_panel()
        else:
            save_pos()

    cv.bind("<ButtonPress-1>", press)
    cv.bind("<B1-Motion>", motion)
    cv.bind("<ButtonRelease-1>", release)

    menu = tk.Menu(root, tearoff=0)
    menu.add_command(label="打开完整页面", command=open_page)
    menu.add_command(label="面板开关", command=toggle_panel)

    def reset_ball():
        root.geometry(f"+{sw - BALL - 24}+90")
        save_pos()
        place_panel()

    menu.add_command(label="复位到右上角", command=reset_ball)
    menu.add_command(label="退出", command=lambda: root.destroy())
    cv.bind("<Button-3>", lambda e: menu.post(e.x_root, e.y_root))

    battle_ref = {"active": False}
    ui_state = {"mouse_down": False}

    def _mouse_press(_e=None):
        ui_state["mouse_down"] = True

    def _mouse_release(_e=None):
        ui_state["mouse_down"] = False

    root.bind_all("<ButtonPress-1>", _mouse_press, add="+")
    root.bind_all("<ButtonRelease-1>", _mouse_release, add="+")

    def bind_select(widget, key):
        def on_click(_e=None):
            selected_ref["key"] = None if selected_ref["key"] == key else key
            root.after(10, lambda: refresh(False))
        def apply(w):
            try:
                w.configure(cursor="hand2")
            except Exception:
                pass
            w.bind("<ButtonRelease-1>", on_click)
            for c in w.winfo_children():
                apply(c)
        apply(widget)

    def refresh(schedule=True):
        if ui_state["mouse_down"]:
            # 按住鼠标时不要销毁/重建行控件，否则点击中的控件被销毁会像“抢鼠标”
            if schedule:
                root.after(80, refresh)
            return
        st = app.status()
        s = st["stats"]
        cap = st.get("capture") or {}
        battle = st.get("battle") or {}
        b_active = bool(battle.get("active"))
        if b_active and not battle_ref["active"]:
            # 进入战斗时自动展开面板（只在开战瞬间自动一次，不强制打扰）
            if not panel_ref["visible"]:
                panel_ref["visible"] = True
                panel.deiconify()
                panel.lift()
                _win_no_activate(panel)
                place_panel()
            battle_ref["active"] = True
            if not panel_ref["visible"]:
                pass
        elif not b_active:
            battle_ref["active"] = False
        radius = app.range_m
        if str(range_var.get()) != f"{radius}m":
            range_var.set(f"{radius}m")
        actors_all = [a for a in st["actors"] if a.get("is_wild_pet") or a.get("is_chess")]
        near = [a for a in actors_all if a.get("distance_m") is None or a["distance_m"] <= radius]
        near.sort(key=lambda a: (a.get("distance_m") is None, a.get("distance_m") or 0))

        def key_near(a):
            return f"n|{a.get('session')}|{a.get('actor_id')}"

        def key_unit(prefix, e):
            return f"{prefix}|{e.get('side')}|{e.get('slot_id')}"

        sel_key = selected_ref["key"]
        sel_item, sel_group = None, None
        if sel_key:
            for a in near:
                if key_near(a) == sel_key:
                    sel_item, sel_group = a, "near"
                    break
            if sel_item is None:
                for a in (st.get("actors") or []):
                    if key_near(a) == sel_key:
                        sel_item, sel_group = a, "near"
                        break
            if sel_item is None:
                for e in (battle.get("enemies") or []):
                    if key_unit("e", e) == sel_key:
                        sel_item, sel_group = e, "enemy"
                        break
            if sel_item is None:
                for e in (battle.get("allies") or []):
                    if key_unit("a", e) == sel_key:
                        sel_item, sel_group = e, "ally"
                        break
        if sel_item is not None:
            nm = sel_item.get("name") or f"#{sel_item.get('cfg_id') or sel_item.get('form_id')}"
            parts = [nm]
            hp, wp_ = sel_item.get("height_pct"), sel_item.get("weight_pct")
            if sel_group == "near":
                parts.append(f"cfg {sel_item.get('cfg_id')}")
                if sel_item.get("is_wild_pet"):
                    parts.append(f"声 {sel_item.get('voice')}")
                    parts.append(f"高 {sel_item.get('height_m')}m" + (f"({hp:.0f}%)" if isinstance(hp, (int, float)) else ""))
                    parts.append(f"重 {sel_item.get('weight_kg')}kg" + (f"({wp_:.0f}%)" if isinstance(wp_, (int, float)) else ""))
                else:
                    parts.append(f"Lv {sel_item.get('lv')} 表情 {sel_item.get('chess_emotion_id')}")
                if sel_item.get("distance_m") is not None:
                    parts.append(f"距 {sel_item.get('distance_m'):.0f}m")
            else:
                parts.append(f"slot {sel_item.get('slot_id')} Lv{sel_item.get('level')}")
                parts.append(f"声 {sel_item.get('voice')}")
                parts.append(f"高 {sel_item.get('height_m')}m" + (f"({hp:.0f}%)" if isinstance(hp, (int, float)) else ""))
                parts.append(f"重 {sel_item.get('weight_kg')}kg" + (f"({wp_:.0f}%)" if isinstance(wp_, (int, float)) else ""))
                if sel_item.get("nature_name") and sel_item.get("nature_name") != "未知":
                    parts.append("性格 " + sel_item["nature_name"])
                if sel_item.get("blood_name"):
                    parts.append("血脉 " + sel_item["blood_name"])
            if sel_item.get("medals"):
                parts.append("★" + "/".join(sel_item["medals"]))
            sel_copy_ref["name"] = nm
            sel_copy_ref["text"] = "  ".join(parts)
        else:
            sel_copy_ref["name"] = ""
            sel_copy_ref["text"] = ""
        enemies_b = battle.get("enemies") or []
        allies_b = battle.get("allies") or []
        medal_any = any(a.get("medals") for a in near) or \
            (b_active and any(e.get("medals") for e in enemies_b + allies_b))
        interesting = any(
            a.get("is_big_chess") or a.get("shiny") or a.get("polluted") or a.get("colorful") or
            any(m in ("婉转声", "粗嗓门") for m in (a.get("medals") or [])) for a in near)
        no_key = cap.get("running") and s.get("ack_keys", 0) == 0 and s.get("no_key_frames", 0) > 0

        cv.itemconfig(count_txt, text=str(len(near)))
        if not cap.get("running"):
            outline, sub = "#5a6577", "未抓包"
        elif no_key:
            outline, sub = "#ff5c7a", "无密钥"
        elif b_active:
            outline, sub = "#ff7a45", "战斗"
        elif medal_any:
            outline, sub = "#ffd166", "牌子"
        elif interesting:
            outline, sub = "#ffb84d", "附近"
        else:
            outline, sub = "#5aa9ff", "附近"
        cv.itemconfig(oval, outline=outline)
        cv.itemconfig(sub_txt, text=sub)
        cv.itemconfig(arc, outline=("#ffe7a3" if (medal_any or b_active) else "#8cc8ff"),
                      width=(3 if medal_any else 2))
        st_medal = "normal" if medal_any else "hidden"
        cv.itemconfig(medal_badge, state=st_medal)
        cv.itemconfig(medal_star, state=st_medal)
        dot_on = interesting or b_active
        dot_color = "#ff7a45" if b_active else "#ffb84d"
        cv.itemconfig(dot, fill=(dot_color if dot_on else ""), outline=(dot_color if dot_on else ""))

        btn_cap.config(text=("停止抓包" if cap.get("running") else "开始抓包"))
        warns = []
        if cap.get("error"):
            warns.append("抓包错误: " + cap["error"])
        if no_key:
            warns.append("已抓到数据但没拿到会话密钥：请完全退出游戏后重新启动登录（先抓包后登录）。")
        warn_text = "\n".join(warns)
        if warn_text:
            note_lbl.config(text=warn_text)
            if not note_lbl.winfo_manager():
                note_lbl.pack(fill="x", padx=8, after=header)
        else:
            if note_lbl.winfo_manager():
                note_lbl.pack_forget()

        for w in body.winfo_children():
            w.destroy()
        if sel_item is not None:
            tk.Label(body, text="▶ 已选  " + sel_copy_ref["text"], bg="#16263d", fg="#9fd0ff",
                     font=("Microsoft YaHei", 8), anchor="w", justify="left",
                     wraplength=PANEL_W - 24, padx=6, pady=2).pack(fill="x", pady=(0, 4))
        if b_active:
            bid = battle.get("battle_id")
            tk.Label(body, text="⚔ 战斗中 · 敌方精灵" + (f"  #{bid}" if bid else ""), bg="#2a1a12",
                     fg="#ffb84d", font=("Microsoft YaHei", 9, "bold"), anchor="w", padx=6, pady=2).pack(fill="x", pady=(0, 4))
            enemies = battle.get("enemies") or []
            shells = [e for e in enemies if e.get("is_shell")]
            enemies = [e for e in enemies if not e.get("is_shell")]
            if not enemies:
                msg_e = "龙棋士外壳（护盾中），等待真身数据…" if shells else "等待敌方单位数据…"
                tk.Label(body, text=msg_e, bg=BG, fg="#8b98ad",
                         font=("Microsoft YaHei", 8), anchor="w").pack(anchor="w", pady=2)
            for e in enemies[:4]:
                ekey = key_unit("e", e)
                is_sel = (sel_key == ekey)
                recent = bool(e.get("recent"))
                medals = e.get("medals") or []
                blood_polluted = bool(e.get("blood_name") and "污染" in e["blood_name"])
                if is_sel:
                    card_bg, card_border = "#15324f", "#5aa9ff"
                elif recent:
                    card_bg, card_border = "#3a2414", "#ffb84d"
                elif blood_polluted:
                    card_bg, card_border = "#251a33", "#b47cff"
                elif medals:
                    card_bg, card_border = "#2e2716", "#ffd166"
                else:
                    card_bg, card_border = "#241812", "#6a3a22"
                card = tk.Frame(body, bg=card_bg, highlightbackground=card_border, highlightthickness=1)
                card.pack(fill="x", pady=(0, 4))
                t1 = ("▶ " if is_sel else "") + f"{e.get('slot_id', '')}  {e.get('name', '')}  Lv{e.get('level', '?')}"
                if medals:
                    t1 += "   ★ " + "/".join(medals)
                if recent:
                    t1 += "   ● 刚更新"
                tk.Label(card, text=t1, bg=card_bg, fg="#ffe8c7", font=("Microsoft YaHei", 9, "bold"),
                         anchor="w", padx=5, pady=1).pack(fill="x", anchor="w")
                v = e.get("voice")
                vl = ""
                if v is not None:
                    vl = "婉转声" if v >= 96 else ("粗嗓门" if v <= -96 else "")
                hp, wp2 = e.get("height_pct"), e.get("weight_pct")
                hs = (f"{e.get('height_m', 0):.2f}m" if e.get("height_m") is not None else "—") + \
                     (f" {hp:.0f}%" if isinstance(hp, (int, float)) else "")
                ws = (f"{e.get('weight_kg', 0):.2f}kg" if e.get("weight_kg") is not None else "—") + \
                     (f" {wp2:.0f}%" if isinstance(wp2, (int, float)) else "")
                vtxt = (f"{v} {vl}" if v is not None else "—")
                tk.Label(card, text=f"声音 {vtxt}   身高 {hs}   体重 {ws}", bg=card_bg, fg="#e6edf7",
                         font=("Microsoft YaHei", 8), anchor="w", padx=5).pack(fill="x", anchor="w")
                extra = []
                if e.get("nature_name") and e.get("nature_name") != "未知":
                    extra.append("性格 " + e["nature_name"])
                if e.get("blood_name"):
                    extra.append("血脉 " + e["blood_name"])
                if extra:
                    tk.Label(card, text="   ".join(extra), bg=card_bg,
                             fg=("#c58cff" if blood_polluted else "#ffb84d"),
                             font=("Microsoft YaHei", 8), anchor="w", padx=5).pack(fill="x", anchor="w")
                bind_select(card, ekey)
            if shells:
                text_s = "外壳：" + "、".join(f"{e.get('name', '龙棋士')} Lv{e.get('level', '?')}" for e in shells) + \
                         "（护盾中；其自身声音/体型是棋子默认值，不适用，真身见上方）"
                tk.Label(body, text=text_s, bg=BG, fg="#8b98ad", font=("Microsoft YaHei", 8),
                         anchor="w", justify="left", wraplength=PANEL_W - 24).pack(fill="x", anchor="w")
            allies = battle.get("allies") or []
            if allies:
                tk.Label(body, text="我方队伍", bg=BG, fg="#8b98ad", font=("Microsoft YaHei", 8, "bold"),
                         anchor="w").pack(fill="x", pady=(2, 0))
                for a in allies[:6]:
                    akey = key_unit("a", a)
                    is_sel = (sel_key == akey)
                    medals = a.get("medals") or []
                    t = f"{a.get('slot_id', '')} {a.get('name', '')} Lv{a.get('level', '?')}"
                    v = a.get("voice")
                    if v is not None:
                        t += f"  声{v}" + ("婉转" if v >= 96 else ("粗嗓" if v <= -96 else ""))
                    if medals:
                        t += "  ★" + "/".join(medals)
                    if a.get("blood_name"):
                        t += "  " + a["blood_name"]
                    blood_polluted = bool(a.get("blood_name") and "污染" in a["blood_name"])
                    bg_c = "#15324f" if is_sel else ("#251a33" if blood_polluted else ("#2e2716" if medals else "#111a28"))
                    fg_c = "#e6edf7" if is_sel else ("#d9b8ff" if blood_polluted else ("#ffe8c7" if medals else "#9fd0ff"))
                    arow = tk.Frame(body, bg=bg_c)
                    arow.pack(fill="x", anchor="w")
                    tk.Label(arow, text=("▶ " if is_sel else "") + t, bg=bg_c, fg=fg_c,
                             font=("Microsoft YaHei", 8), anchor="w", padx=5, pady=1).pack(fill="x", anchor="w")
                    bind_select(arow, akey)
            tk.Label(body, text="附近精灵 / 龙棋士", bg=BG, fg="#8b98ad", font=("Microsoft YaHei", 8),
                     anchor="w").pack(fill="x", pady=(2, 2))
        if not near:
            if not cap.get("running"):
                msg = "未开始抓包：点上方“开始抓包”，再启动/登录游戏。"
            elif s.get("data_messages", 0) == 0:
                msg = "已抓包，等待数据…请进入游戏并走到野生精灵 / 龙棋士附近。"
            else:
                msg = f"{radius}m 内没有野生精灵 / 龙棋士。"
            tk.Label(body, text=msg, bg=BG, fg="#8b98ad", font=("Microsoft YaHei", 9),
                     justify="left", wraplength=PANEL_W - 24, anchor="w").pack(anchor="w", pady=4)
        else:
            for a in near[:10]:
                nkey = key_near(a)
                is_sel = (sel_key == nkey)
                medals = a.get("medals") or []
                polluted = bool(a.get("polluted"))
                if is_sel:
                    row_bg, row_border = "#15324f", "#5aa9ff"
                elif polluted:
                    row_bg, row_border = "#251a33", "#b47cff"
                elif medals:
                    row_bg, row_border = "#2e2716", "#ffd166"
                else:
                    row_bg, row_border = BG, BG
                row = tk.Frame(body, bg=row_bg,
                               highlightbackground=row_border,
                               highlightthickness=(1 if (is_sel or medals or polluted) else 0))
                row.pack(fill="x", pady=(0, 4))
                dist = f"{a['distance_m']:.0f}m" if a.get("distance_m") is not None else "--"
                name = a.get("name") or f"#{a.get('cfg_id')}"
                if a.get("stale"):
                    name += " [历史]"
                t1 = ("▶ " if is_sel else "") + f"{dist:>4}  {name}"
                if a.get("is_chess"):
                    t1 += "  [龙棋士·大 110%]" if a.get("is_big_chess") else "  [龙棋士·小 80%]"
                if medals:
                    t1 += "  ★ " + "/".join(medals)
                marks = "".join(t for t, ok in (("异色 ", a.get("shiny")), ("污染 ", a.get("polluted")),
                                                ("炫彩 ", a.get("colorful"))) if ok)
                if marks:
                    t1 += "  " + marks.strip()
                tk.Label(row, text=t1, bg=row_bg,
                         fg=("#e6edf7" if is_sel else ("#e6d4ff" if polluted else ("#ffe8c7" if medals else "#e6edf7"))),
                         font=("Microsoft YaHei", 9, "bold"), anchor="w").pack(anchor="w")
                if a.get("is_chess"):
                    t2 = f"Lv {a.get('lv', '')}   表情 {a.get('chess_emotion_id', 0)}"
                else:
                    v = int(a.get("voice", 0) or 0)
                    vl = a.get("voice_label") or ""
                    hp, wp_ = a.get("height_pct"), a.get("weight_pct")
                    hs = f"{a.get('height_m', 0):.2f}m" + (f" {hp:.0f}%" if isinstance(hp, (int, float)) else "")
                    ws = f"{a.get('weight_kg', 0):.2f}kg" + (f" {wp_:.0f}%" if isinstance(wp_, (int, float)) else "")
                    t2 = f"声 {v} {vl}   {hs}   {ws}   Lv {a.get('lv', '')}"
                tk.Label(row, text=t2, bg=row_bg, fg="#8b98ad", font=("Microsoft YaHei", 8),
                         anchor="w").pack(anchor="w")
                bind_select(row, nkey)
            if len(near) > 10:
                tk.Label(body, text=f"…还有 {len(near) - 10} 只，点“网页”看全部", bg=BG, fg="#8b98ad",
                         font=("Microsoft YaHei", 8)).pack(anchor="w")

        pp = (st.get("players") or [None])[0]
        foot = f"127.0.0.1:{app.port}  范围 {radius}m  解密 {s.get('data_messages', 0)}  会话 {s.get('sessions', 0)}"
        if pp:
            foot += f"  玩家 {pp['pos']['x']},{pp['pos']['y']},{pp['pos']['z']}  场景 {pp['scene_res']}"
        if time.time() < toast_ref["until"]:
            footer.config(text=toast_ref["text"], fg="#ffb84d")
        else:
            footer.config(text=foot, fg="#8b98ad")
        if panel_ref["visible"]:
            place_panel()
        if schedule:
            root.after(1000, refresh)

    refresh()
    root.mainloop()


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--db", default=os.path.join(STATE_DIR, "data", "observations.db"))
    ap.add_argument("--live", action="store_true", help="启动后立即开始抓包")
    ap.add_argument("--iface", help="抓包网卡（NPF 设备名或 friendly name）")
    ap.add_argument("--replay", nargs="+", help="回放 pcap/pcapng 文件")
    ap.add_argument("--overlay", action="store_true", help="打开置顶悬浮球（单击展开面板）")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--list-ifaces", action="store_true")
    ap.add_argument("--seed-key", action="append", default=[],
                    help="客户端端口=16字节hex密钥（手动恢复抓包前已建立的会话），可重复")
    args = ap.parse_args()
    seed_keys = {}
    for item in args.seed_key:
        try:
            p, k = item.split("=", 1)
            seed_keys[int(p)] = bytes.fromhex(k.strip())
        except Exception as ex:
            _say("无效 --seed-key:", item, ex)
            return 2

    if args.list_ifaces:
        for x in list_interfaces():
            _say(("* " if x["recommended"] else "  ") + f"{x['id']}  {x['name']}  ({x['description']})  {x['ips']}")
        return

    try:
        os.makedirs(os.path.join(STATE_DIR, "data"), exist_ok=True)
    except Exception:
        pass
    app = App(args.port, args.bind, args.db, args.replay, seed_keys=seed_keys)
    if args.live:
        ok, msg = app.start_live(args.iface)
        _say(f"live capture: {msg}")
    Handler.app = app
    httpd = ThreadingHTTPServer((args.bind, args.port), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://{args.bind}:{args.port}/"
    _say(f"UI: {url}")
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        if args.overlay:
            run_overlay(app)
        else:
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        app.stop_live()
        httpd.shutdown()


if __name__ == "__main__":
    main()
