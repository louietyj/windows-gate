# /// script
# requires-python = ">=3.11"
# dependencies = ["aiohttp>=3.9", "pystray>=0.19", "pillow>=10"]
# ///
"""Approval gate between cloud Claude and this PC, with one backend per thing it guards.

    claude.ai --> gate.louietyj.me (relay/worker.js) <--WebSocket-- relay_link.py --> :9340  --> windows-mcp      (mcp_windows.py)
                                                                                --> :19870 --> pinchtab bridge  (pinchtab_windows.py)

With --box, the PC is one "box" of the relay: it joins once (Louie approves its code
at gate.louietyj.me/approve) and then dials out, so it needs no tunnel. --tunnel
still runs the old cloudflared path, alone or beside the relay.

A backend's own credential (the connector bearer, the browser gate key) only lets
a caller ask. Doing anything needs a grant, and only Louie's click in the approval
dialog creates one. Grants live only in memory, are scoped to their backend and
lapse when idle or at a cap; the tray icon and its window list and revoke them.

The gate supervises its children (windows-mcp, the pinchtab bridge, and with
--tunnel `cloudflared tunnel run`) in a kill-on-close job object, so they die
with it.
"""
import argparse
import asyncio
import collections
import ctypes
import ctypes.wintypes as wt
import dataclasses
import hashlib
import hmac
import json
import logging
import os
import pathlib
import queue
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
import webbrowser
from tkinter import messagebox, ttk

import pystray
from PIL import Image, ImageDraw

import relay_link

LOCAL = pathlib.Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir())
# Moved by set_data() before anything is written. Read these as gate.DATA etc. at
# call time, never with `from gate import DATA`.
DATA = LOCAL / "mcp-windows-gate"
AUDIT = DATA / "audit.jsonl"
PIDFILE = DATA / "gate.pid"

log = logging.getLogger("gate")


def set_data(path):
    global DATA, AUDIT, PIDFILE
    DATA = pathlib.Path(path)
    DATA.mkdir(parents=True, exist_ok=True)
    AUDIT = DATA / "audit.jsonl"
    PIDFILE = DATA / "gate.pid"


# --------------------------------------------------------------------------- grants

@dataclasses.dataclass
class Grant:
    id: str
    backend: str
    purpose: str
    origin: str  # the caller's IP, or the agent name it gave
    idle: int
    cap: int
    created: float
    last_used: float
    code: str = ""
    calls: int = 0

    @property
    def short(self):
        return self.id[:7] + "…"


class Grants:
    def __init__(self):
        self.lock = threading.Lock()
        self.live: dict[str, Grant] = {}
        self.paused = False
        self.on_change = lambda: None
        # "g.<box>." on a relay box, so the hub can route a call by its grant.
        self.prefix = "g_"

    def _changed(self):
        # The tray redraw must never fail a request that is granting or using access.
        try:
            self.on_change()
        except Exception:
            log.exception("tray refresh failed")

    def _expiry(self, g, now):
        if now - g.created > g.cap:
            return f"grant {g.short} hit its {g.cap // 60} min cap"
        if now - g.last_used > g.idle:
            return f"grant {g.short} lapsed after {g.idle // 60} min idle"
        return None

    def use(self, gid, backend):
        """Return (grant, None) if gid is live for backend, else (None, reason)."""
        if not gid:
            return None, "no grant"
        if self.paused:
            return None, "Louie has paused the gate"
        now = time.time()
        with self.lock:
            g = next((g for k, g in self.live.items() if hmac.compare_digest(k, gid)), None)
            if g is None or g.backend != backend:
                return None, "unknown or revoked grant"
            why = self._expiry(g, now)
            if why:
                del self.live[g.id]
            else:
                g.last_used = now
                g.calls += 1
        if why:
            audit(backend=g.backend, event="grant_expired", purpose=g.purpose, why=why)
            self._changed()
            return None, why
        return g, None

    def create(self, backend, purpose, origin, idle, cap, code=""):
        now = time.time()
        g = Grant(self.prefix + secrets.token_urlsafe(18), backend, purpose, origin, idle, cap, now, now, code)
        with self.lock:
            self.live[g.id] = g
        self._changed()
        return g

    def revoke(self, gid=None, backend=None, why="revoked"):
        """Revoke one grant, a backend's, or (no arguments) every one."""
        with self.lock:
            doomed = [g for k, g in self.live.items()
                      if (gid is None or k == gid) and (backend is None or g.backend == backend)]
            for g in doomed:
                del self.live[g.id]
        for g in doomed:
            audit(backend=g.backend, event="grant_" + why, purpose=g.purpose)
        self._changed()
        return len(doomed)

    def sweep(self):
        now = time.time()
        with self.lock:
            dead = [(g, self._expiry(g, now)) for g in self.live.values() if self._expiry(g, now)]
            for g, _ in dead:
                del self.live[g.id]
        for g, why in dead:
            audit(backend=g.backend, event="grant_expired", purpose=g.purpose, why=why)
        if dead:
            self._changed()

    def snapshot(self, backend=None):
        with self.lock:
            gs = [dataclasses.replace(g) for g in self.live.values() if backend is None or g.backend == backend]
        return sorted(gs, key=lambda g: g.created)


def fingerprint(gid):
    return hashlib.sha256(gid.encode()).hexdigest()[:8] if gid else None


# The window's activity list; audit.jsonl keeps everything.
RECENT: collections.deque = collections.deque(maxlen=300)


def audit(**rec):
    rec = {"t": time.strftime("%Y-%m-%d %H:%M:%S"), **rec}
    RECENT.appendleft(rec)
    with AUDIT.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


def ago(t):
    m = int((time.time() - t) // 60)
    return f"{m} min" if m else "<1 min"


def activity_row(rec, core):
    detail = rec.get("tool") or " ".join(x for x in (rec.get("method"), rec.get("path")) if x) or rec.get("purpose") or ""
    if rec.get("args"):
        detail += "  " + rec["args"]
    result = rec.get("decision") or rec.get("status") or rec.get("error") or rec.get("why") or ""
    return rec.get("t", ""), core.label(rec.get("backend", "")), rec.get("event", ""), detail[:300], str(result)


def load_secret(name):
    """A per-backend credential, generated once and kept in DATA."""
    path = DATA / name
    if not path.exists():
        path.write_text(secrets.token_urlsafe(32), encoding="ascii")
    return path.read_text(encoding="ascii").strip()


# --------------------------------------------------------------------------- children

class _IoCounters(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _BasicLimit(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wt.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wt.DWORD),
        ("Affinity", ctypes.c_size_t), ("PriorityClass", wt.DWORD), ("SchedulingClass", wt.DWORD),
    ]


class _ExtendedLimit(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimit), ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class KillOnCloseJob:
    """Children assigned here die when the gate exits, however it exits."""

    def __init__(self):
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.restype = wt.HANDLE
        k32.OpenProcess.restype = wt.HANDLE
        self.k32 = k32
        self.job = k32.CreateJobObjectW(None, None)
        info = _ExtendedLimit()
        info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        k32.SetInformationJobObject(wt.HANDLE(self.job), 9, ctypes.byref(info), ctypes.sizeof(info))

    def add(self, pid):
        h = self.k32.OpenProcess(0x0101, False, pid)  # PROCESS_SET_QUOTA | PROCESS_TERMINATE
        if h:
            self.k32.AssignProcessToJobObject(wt.HANDLE(self.job), wt.HANDLE(h))
            self.k32.CloseHandle(wt.HANDLE(h))


def _creation_time(k32, handle):
    times = [wt.FILETIME() for _ in range(4)]
    if not k32.GetProcessTimes(wt.HANDLE(handle), *(ctypes.byref(t) for t in times)):
        return None
    return (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime


def replace_previous():
    """Terminate the previous gate (a task stop kills only the uvw launcher), then record ourselves.

    The pid file pairs PID with creation time, so a recycled PID never matches.
    """
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wt.HANDLE
    try:
        pid, created = (int(x) for x in PIDFILE.read_text().split())
    except (OSError, ValueError):
        pid = None
    if pid and pid != os.getpid():
        h = k32.OpenProcess(0x1001, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE
        if h:
            if _creation_time(k32, h) == created:
                log.info("terminating previous gate (pid %s)", pid)
                k32.TerminateProcess(wt.HANDLE(h), 1)
                k32.WaitForSingleObject(wt.HANDLE(h), 5000)
            k32.CloseHandle(wt.HANDLE(h))
    me = k32.OpenProcess(0x1000, False, os.getpid())
    PIDFILE.write_text(f"{os.getpid()} {_creation_time(k32, me)}")
    k32.CloseHandle(wt.HANDLE(me))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def supervise(name, argv, job):
    """Run argv forever, restarting it if it dies."""
    logf = (DATA / f"{name}.log").open("ab")
    while True:
        log.info("starting %s", name)
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=logf, stderr=logf, creationflags=subprocess.CREATE_NO_WINDOW)
        job.add(proc.pid)
        rc = await proc.wait()
        log.warning("%s exited with %s; restarting in 3 s", name, rc)
        await asyncio.sleep(3)


# --------------------------------------------------------------------------- UI

@dataclasses.dataclass
class DialogReq:
    heading: str
    purpose: str
    origin: str
    note: str
    code: str
    hold: int
    loop: asyncio.AbstractEventLoop
    fut: asyncio.Future
    win: tk.Toplevel | None = None


class UI:
    """Tk on the main thread; everything else posts to it through self.q."""

    def __init__(self):
        self.root = tk.Tk()
        set_window_icon(self.root)
        self.root.withdraw()
        self.q: queue.Queue = queue.Queue()
        self.root.after(100, self._pump)
        self.window = None
        self.enroll_win = None

    def post(self, *cmd):
        self.q.put(cmd)

    def _pump(self):
        # Reschedule first: a command that raises or blocks must never stop the dialogs.
        self.root.after(100, self._pump)
        while True:
            try:
                cmd, *rest = self.q.get_nowait()
            except queue.Empty:
                return
            try:
                getattr(self, "_do_" + cmd)(*rest)
            except Exception:
                log.exception("UI command %s failed", cmd)

    async def ask(self, heading, purpose, origin, note, hold, code=""):
        """True (allowed), False (denied) or None (unanswered within hold seconds)."""
        loop = asyncio.get_running_loop()
        req = DialogReq(heading, purpose, origin, note, code, hold, loop, loop.create_future())
        self.post("dialog", req)
        try:
            return await asyncio.wait_for(asyncio.shield(req.fut), hold)
        except asyncio.TimeoutError:
            return None
        finally:
            if not req.fut.done():
                self.post("close", req)

    def _decide(self, req, value):
        def set_():
            if not req.fut.done():
                req.fut.set_result(value)
        req.loop.call_soon_threadsafe(set_)
        self._do_close(req)

    def _do_close(self, req):
        if req.win is not None:
            req.win.destroy()
            req.win = None

    def _do_dialog(self, req):
        w = tk.Toplevel(self.root)
        req.win = w
        w.title("Windows Gate: grant access?")
        w.attributes("-topmost", True)
        w.resizable(False, False)
        w.protocol("WM_DELETE_WINDOW", lambda: self._decide(req, False))
        w.bind("<Escape>", lambda e: self._decide(req, False))

        pad = {"padx": 14, "pady": (10, 0), "anchor": "w"}
        tk.Label(w, text=req.heading, font=("Segoe UI", 13, "bold")).pack(**pad)
        tk.Label(w, text=f"from {req.origin} at {time.strftime('%H:%M:%S')}",
                 font=("Segoe UI", 9), fg="#555").pack(padx=14, anchor="w")
        txt = tk.Text(w, width=72, height=min(8, 2 + len(req.purpose) // 70),
                      font=("Segoe UI", 10), wrap="word", relief="solid", borderwidth=1)
        txt.insert("1.0", req.purpose[:2000])
        txt.configure(state="disabled")
        txt.pack(padx=14, pady=8, fill="x")
        if req.code:
            tk.Label(w, text=f"Code  {req.code}", font=("Consolas", 18, "bold")).pack(padx=14, anchor="w")
            tk.Label(w, text="It must match the code Claude wrote in the chat.",
                     font=("Segoe UI", 9), fg="#555").pack(padx=14, anchor="w")
        tk.Label(w, text=req.note + " Only allow a request you just made.",
                 font=("Segoe UI", 9), wraplength=520, justify="left").pack(padx=14, pady=(8, 0), anchor="w")

        row = tk.Frame(w)
        row.pack(fill="x", padx=14, pady=12)
        left = tk.Label(row, font=("Segoe UI", 9), fg="#555")
        left.pack(side="left")
        deny = tk.Button(row, text="Deny", width=10, command=lambda: self._decide(req, False))
        deny.pack(side="right")
        tk.Button(row, text="Allow", width=10, command=lambda: self._decide(req, True)).pack(side="right", padx=8)

        deadline = time.monotonic() + req.hold

        def tick():
            if req.win is None:
                return
            remaining = int(deadline - time.monotonic())
            if remaining <= 0:
                self._do_close(req)
                return
            left.configure(text=f"Auto-deny in {remaining} s")
            w.after(1000, tick)
        tick()
        w.update_idletasks()
        x = (w.winfo_screenwidth() - w.winfo_width()) // 2
        y = (w.winfo_screenheight() - w.winfo_height()) // 3
        w.geometry(f"+{x}+{y}")
        w.lift()
        w.focus_force()
        # Space activates the focused button: a keystroke meant for another window
        # as this one grabs focus must deny, never allow.
        deny.focus_set()
        w.bell()

    def _do_copy(self, text):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)

    def _do_enroll(self, code, url):
        self._do_enroll_close()
        w = self.enroll_win = tk.Toplevel(self.root)
        w.title("Join this PC to the gate")
        w.attributes("-topmost", True)
        w.resizable(False, False)
        tk.Label(w, text="To approve this PC, open on any device:", font=("Segoe UI", 11)).pack(padx=16, pady=(14, 2), anchor="w")
        link = tk.Label(w, text=url, font=("Segoe UI", 12, "underline"), fg="#1a5fb4", cursor="hand2")
        link.pack(padx=16, anchor="w")
        link.bind("<Button-1>", lambda e: webbrowser.open(url))
        tk.Label(w, text="and enter the code:", font=("Segoe UI", 11)).pack(padx=16, pady=(10, 0), anchor="w")
        tk.Label(w, text=code, font=("Consolas", 26, "bold")).pack(padx=16, pady=(2, 4), anchor="w")
        tk.Label(w, text="The code expires in 10 minutes.", font=("Segoe UI", 9), fg="#555").pack(padx=16, pady=(0, 14), anchor="w")
        w.update_idletasks()
        w.geometry(f"+{(w.winfo_screenwidth() - w.winfo_width()) // 2}+{(w.winfo_screenheight() - w.winfo_height()) // 3}")
        w.lift()

    def _do_enroll_close(self):
        if self.enroll_win is not None:
            self.enroll_win.destroy()
            self.enroll_win = None

    def _do_notice(self, text, quit_fn=None):
        """Not a messagebox: a modal one would hold the UI thread, and every dialog with it."""
        w = tk.Toplevel(self.root)
        w.title("Windows Gate")
        w.attributes("-topmost", True)
        w.resizable(False, False)
        tk.Label(w, text=text, font=("Segoe UI", 10), wraplength=440, justify="left").pack(padx=16, pady=(14, 8), anchor="w")

        def ok():
            w.destroy()
            if quit_fn:
                threading.Thread(target=quit_fn, daemon=True).start()
        ttk.Button(w, text="OK", command=ok).pack(pady=(0, 12))
        w.protocol("WM_DELETE_WINDOW", ok)
        w.update_idletasks()
        w.geometry(f"+{(w.winfo_screenwidth() - w.winfo_width()) // 2}+{(w.winfo_screenheight() - w.winfo_height()) // 3}")
        w.lift()

    def _do_settings(self, core):
        import app
        app.settings_window(self, core)

    def _do_window(self, core):
        """The status window: what has access, what it did, and buttons to stop it."""
        if self.window is not None and self.window.winfo_exists():
            self.window.deiconify()
            self.window.lift()
            self.window.focus_force()
            return
        w = self.window = tk.Toplevel(self.root)
        w.title("Windows Gate")
        w.geometry("1000x620")
        w.minsize(760, 440)
        pad = {"padx": 12, "anchor": "w"}

        header = tk.Label(w, font=("Segoe UI", 12, "bold"))
        header.pack(pady=(10, 2), **pad)
        relay_label = tk.Label(w, font=("Segoe UI", 9), anchor="w")
        if core.link:
            relay_label.pack(**pad)
        status_rows = []
        for b in core.backends:
            row = tk.Frame(w)
            row.pack(fill="x", padx=12, pady=1)
            label = tk.Label(row, font=("Segoe UI", 9), anchor="w")
            label.pack(side="left")
            buttons = []
            for text, action, enabled in b.actions():
                btn = ttk.Button(row, text=text, command=action)
                btn.pack(side="right", padx=2)
                buttons.append((btn, enabled))
            status_rows.append((b, label, buttons))

        tk.Label(w, text="Live grants", font=("Segoe UI", 10, "bold")).pack(pady=(10, 2), **pad)
        cols = {"backend": 90, "origin": 120, "code": 55, "purpose": 420, "age": 70, "idle": 70, "calls": 55}
        grants_tv = ttk.Treeview(w, columns=list(cols), show="headings", height=6)
        for c, width in cols.items():
            grants_tv.heading(c, text=c.capitalize())
            grants_tv.column(c, width=width, stretch=c == "purpose")
        grants_tv.pack(fill="x", padx=12)

        row = tk.Frame(w)
        row.pack(fill="x", padx=12, pady=6)
        ttk.Button(row, text="Revoke selected",
                   command=lambda: [core.grants.revoke(gid) for gid in grants_tv.selection()]).pack(side="left")
        ttk.Button(row, text="Revoke all", command=lambda: core.grants.revoke()).pack(side="left", padx=6)
        paused = tk.BooleanVar(value=core.grants.paused)
        ttk.Checkbutton(row, text="Pause: refuse every request and call", variable=paused,
                        command=lambda: core.set_paused(paused.get())).pack(side="left", padx=12)

        tk.Label(w, text="Activity", font=("Segoe UI", 10, "bold")).pack(pady=(8, 2), **pad)
        acols = {"time": 140, "backend": 90, "event": 110, "detail": 520, "result": 110}
        act_tv = ttk.Treeview(w, columns=list(acols), show="headings")
        for c, width in acols.items():
            act_tv.heading(c, text=c.capitalize())
            act_tv.column(c, width=width, stretch=c == "detail")
        act_tv.pack(fill="both", expand=True, padx=12)

        foot = tk.Frame(w)
        foot.pack(fill="x", padx=12, pady=8)
        for b in core.backends:
            for text, value in b.copies():
                ttk.Button(foot, text=text, command=lambda v=value: self._do_copy(v)).pack(side="left", padx=(0, 6))
        ttk.Button(foot, text="Open data folder", command=lambda: os.startfile(DATA)).pack(side="right")
        ttk.Button(foot, text="Open audit log", command=lambda: os.startfile(AUDIT)).pack(side="right", padx=6)
        if core.link:
            ttk.Button(foot, text="Manage all PCs", command=lambda: webbrowser.open(core.args.relay + "/boxes")).pack(side="right")

        shown = {"activity": None}

        def refresh():
            if not w.winfo_exists():
                return
            gs = core.grants.snapshot()
            header.configure(text="Paused: every request and call is refused" if core.grants.paused
                             else f"{len(gs)} live grant(s)", fg="#c0392b" if core.grants.paused else "black")
            paused.set(core.grants.paused)
            relay_label.configure(text=core.relay_line())
            for b, label, buttons in status_rows:
                label.configure(text=f"{b.label}: {b.status()}")
                for btn, enabled in buttons:
                    btn.state(["!disabled"] if enabled() else ["disabled"])
            selected = set(grants_tv.selection())
            grants_tv.delete(*grants_tv.get_children())
            for g in gs:
                grants_tv.insert("", "end", iid=g.id, values=(
                    core.label(g.backend), g.origin, g.code, g.purpose, ago(g.created), ago(g.last_used), g.calls))
            grants_tv.selection_set([g.id for g in gs if g.id in selected])
            head = RECENT[0] if RECENT else None
            if head is not shown["activity"]:
                shown["activity"] = head
                act_tv.delete(*act_tv.get_children())
                for rec in list(RECENT)[:150]:
                    act_tv.insert("", "end", values=activity_row(rec, core))
            w.after(1500, refresh)
        refresh()

    def _do_quit(self):
        self.root.quit()


ICON = pathlib.Path(__file__).with_name("windows-gate.ico")


def set_window_icon(root):
    """The green G on every window of this Tk root, not Tk's feather. A .ico needs Windows."""
    if sys.platform == "win32" and ICON.exists():
        root.iconbitmap(default=str(ICON))


def tray_image(color):
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((4, 4, 60, 60), radius=12, fill=color)
    d.text((22, 16), "G", fill="white", font_size=30)
    return img


IDLE, LIVE, PAUSED_C = "#7a7a7a", "#2e9d4f", "#c0392b"


def build_tray(core, on_quit):
    grants, ui = core.grants, core.ui

    # pystray passes (icon, item) to as many parameters as an action has, defaults
    # included, so values are bound with factories, never `v=value` defaults.
    def revoker(gid):
        return lambda: grants.revoke(gid)

    def copier(value):
        return lambda: ui.post("copy", value)

    def items():
        gs = grants.snapshot()
        yield pystray.MenuItem("Open window", lambda: ui.post("window", core), default=True)
        yield pystray.Menu.SEPARATOR
        if core.link:
            yield pystray.MenuItem(core.relay_line(), None, enabled=False)
        if core.args.app:
            yield pystray.MenuItem("Settings…", lambda: ui.post("settings", core))
            yield pystray.MenuItem("Check for updates", lambda: core.check_updates())
        yield pystray.MenuItem("Paused: every request is refused" if grants.paused
                               else f"{len(gs)} live grant(s)", None, enabled=False)
        for g in gs:
            purpose = g.purpose if len(g.purpose) <= 40 else g.purpose[:39] + "…"
            label = f"{core.label(g.backend)}: {purpose}  ·  idle {ago(g.last_used)}  ·  age {ago(g.created)}"
            yield pystray.MenuItem(label, pystray.Menu(pystray.MenuItem("Revoke", revoker(g.id))))
        yield pystray.MenuItem("Revoke all", lambda: grants.revoke(), enabled=bool(gs))
        yield pystray.MenuItem("Pause (refuse every request and call)",
                               lambda: core.set_paused(not grants.paused), checked=lambda item: grants.paused)
        yield pystray.Menu.SEPARATOR
        for b in core.backends:
            yield pystray.MenuItem(f"{b.label}: {b.status()}", None, enabled=False)
            for text, action, enabled in b.actions():
                yield pystray.MenuItem(text, action, enabled=enabled())
        yield pystray.Menu.SEPARATOR
        for b in core.backends:
            for text, value in b.copies():
                yield pystray.MenuItem(text, copier(value))
        if core.link:
            yield pystray.MenuItem("Manage all PCs…", lambda: webbrowser.open(core.args.relay + "/boxes"))
        yield pystray.MenuItem("Open audit log", lambda: os.startfile(AUDIT) if AUDIT.exists() else None)
        yield pystray.MenuItem("Open data folder", lambda: os.startfile(DATA))
        if core.link:
            yield pystray.MenuItem("Leave (this PC stops being a box)", lambda: core.leave())
        yield pystray.MenuItem("Quit (this PC leaves the gate)" if core.args.portable else "Quit", lambda: on_quit())

    icon = pystray.Icon("windows-gate", tray_image(IDLE), "Windows Gate", pystray.Menu(items))

    def refresh():
        n = len(grants.snapshot())
        icon.icon = tray_image(PAUSED_C if grants.paused else LIVE if n else IDLE)
        icon.title = f"Windows Gate: {'paused' if grants.paused else f'{n} live grant(s)'}"
        icon.update_menu()

    return icon, refresh


# --------------------------------------------------------------------------- core

class Core:
    """What every backend shares: grants, the dialog, the job object, the loop.

    A backend has `name`, `label`, `hostname`, `port`, and `run(stop)`, `shutdown()`,
    `status()`, `actions()` -> [(text, callable, enabled())], `copies()` ->
    [(text, value)], and optionally `grants_changed()` and `paused_changed(paused)`,
    which may be called from any thread.
    """

    def __init__(self, args, grants, ui, job):
        self.args, self.grants, self.ui, self.job = args, grants, ui, job
        self.backends = []
        self.loop: asyncio.AbstractEventLoop | None = None
        self.refresh_tray = lambda: None
        self.toast = lambda text: None  # a Windows notification from the tray icon
        self.quit = lambda: None
        self.link: relay_link.RelayLink | None = None
        self.settings = None  # app.Settings, when installed or portable
        self.update_now: asyncio.Event | None = None
        grants.on_change = self._grants_changed

    def check_updates(self):
        if self.loop and self.update_now:
            self.loop.call_soon_threadsafe(self.update_now.set)

    @property
    def box(self):
        """This PC's name on the relay, or None without one. Joining may rename it."""
        return self.link.box if self.link else None

    def relay_line(self):
        if not self.link:
            return ""
        return f'This PC: "{self.link.box}" · stays {relay_link.describe_lifetime(self.link.lifetime)} · {self.link.status}'

    def link_state(self):
        return {"paused": self.grants.paused, "grants": len(self.grants.snapshot()),
                "chrome_attached": any(getattr(b, "attached", lambda: False)() for b in self.backends)}

    def leave(self):
        """The hub forgets this PC, its saved key is deleted, and the gate quits. Opened
        again, the app asks for a name afresh."""
        if self.link and self.loop:
            fut = self.link.leave()
            if self.settings:
                self.settings.name = None
                self.settings.save()
            threading.Thread(target=lambda: (fut.result(10), self.quit()), daemon=True).start()

    def on_code(self, code, url, expires):
        print(f"\n  To approve this PC, open on any device:   {url}\n"
              f"  and enter the code:                        {code}\n"
              f"  (expires in 10 min)\n", flush=True)
        audit(event="join_code", code=code)
        self.ui.post("enroll", code, url)

    def on_status(self, text):
        if text.startswith(("approved", "connected")):
            self.grants.prefix = f"g.{self.link.box}."
            self.ui.post("enroll_close")
            if self.settings and self.settings.name != self.link.box:  # approved under another name
                self.settings.name = self.link.box
                self.settings.save()
        if text.startswith("approved"):
            print(f"  Approved. Joined as \"{self.link.box}\", staying "
                  f"{relay_link.describe_lifetime(self.link.lifetime)}.\n"
                  f"  Claude can now ASK for access to this PC; every request shows a dialog here.\n", flush=True)
            audit(event="joined", box=self.link.box)
        self.refresh_tray()

    async def run_link(self):
        try:
            await self.link.run()
            why = "the relay link stopped"
        except relay_link.Ended as e:
            why = str(e)
        except Exception as e:
            log.exception("relay link crashed")
            why = f"the relay link crashed: {e!r}"
        audit(event="left_relay", why=why)
        print(f"\n  This PC left the gate: {why}\n", flush=True)
        self.ui.post("enroll_close")
        # With the old tunnel still serving, losing the relay is no reason to stop the gate.
        self.ui.post("notice", f"This PC left the gate: {why}", None if self.args.tunnel else self.quit)

    def label(self, name):
        return next((b.label for b in self.backends if b.name == name), name)

    def call(self, coro):
        """Run a coroutine on the gate's loop, from the Tk or tray thread."""
        return asyncio.run_coroutine_threadsafe(coro, self.loop)

    def _grants_changed(self):
        self.refresh_tray()
        for b in self.backends:
            getattr(b, "grants_changed", lambda: None)()
        if self.link:
            self.link.notify()

    def set_paused(self, paused):
        self.grants.paused = paused
        audit(event="paused" if paused else "resumed")
        for b in self.backends:
            getattr(b, "paused_changed", lambda p: None)(paused)
        self._grants_changed()

    def write_tunnel_config(self):
        lines = [f"tunnel: {self.args.tunnel}", "ingress:"]
        for b in self.backends:
            lines += [f"  - hostname: {b.hostname}", f"    service: http://127.0.0.1:{b.port}"]
        lines.append("  - service: http_status:404")
        path = DATA / "cloudflared.yml"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    async def run(self, stop):
        self.loop = asyncio.get_running_loop()
        tasks = [asyncio.ensure_future(b.run(stop)) for b in self.backends]
        if self.link:
            tasks.append(asyncio.ensure_future(self.run_link()))
        if self.args.app:
            import app
            app.announce_update(self)
            self.update_now = asyncio.Event()
            tasks += [asyncio.ensure_future(app.serve_show(self)),
                      asyncio.ensure_future(app.update_loop(self, self.update_now))]
        if self.args.tunnel:
            cf = shutil.which("cloudflared") or "cloudflared"
            tasks.append(asyncio.ensure_future(supervise("cloudflared", [
                cf, "tunnel", "--no-autoupdate", "--config", str(self.write_tunnel_config()),
                "run", self.args.tunnel], self.job)))

        async def sweeper():
            while True:
                await asyncio.sleep(20)
                self.grants.sweep()
        tasks.append(asyncio.ensure_future(sweeper()))

        await stop.wait()
        for b in self.backends:
            await b.shutdown()
        for t in tasks:
            t.cancel()


# --------------------------------------------------------------------------- main

def main():
    # The backends `from gate import ...`; without this they would load a second
    # copy of this file, with its own activity list.
    sys.modules["gate"] = sys.modules[__name__]
    import mcp_windows
    import pinchtab_windows

    ap = argparse.ArgumentParser()
    ap.add_argument("--app", action="store_true", help="run as the installed app (install.ps1's Start menu entry)")
    ap.add_argument("--portable", action="store_true", help="run without installing: leave the gate on quit (run.ps1)")
    ap.add_argument("--restart", action="store_true", help="with --app: replace a running copy instead of showing it")
    ap.add_argument("--leave", action="store_true", help="with --app: tell the relay this PC is leaving, then exit")
    ap.add_argument("--box", help="join the relay as this PC name ([a-z][a-z0-9-]{0,19}); without it, no relay")
    ap.add_argument("--relay", default="https://gate.louietyj.me", help="the relay's address")
    ap.add_argument("--lifetime", default="forever",
                    help="how long this PC stays joined: close (until the parent window closes), idle:2h, 12h, forever")
    ap.add_argument("--chrome", action="store_true", help="on a relay box, also offer Chrome (pinchtab)")
    ap.add_argument("--parent-pid", type=int, help="leave the relay when this process exits (run.ps1 passes its own)")
    ap.add_argument("--data-dir", help="keep state here (the laptop passes its old mcp-windows-gate folder)")
    ap.add_argument("--tunnel", default="", help="named cloudflared tunnel to run (empty: none)")
    ap.add_argument("--no-replace", dest="replace", action="store_false",
                    help="don't terminate a previously started gate (for a side-by-side test copy)")
    ap.add_argument("--only", choices=["mcp-windows", "pinchtab"], help="run one backend (testing)")
    mcp_windows.add_args(ap)
    pinchtab_windows.add_args(ap)
    args = ap.parse_args()
    args.relay = args.relay.rstrip("/")
    settings = None
    if args.app or args.portable:
        import app
        settings = app.prepare(args)
        if settings is None:
            return
        if args.leave:
            key = DATA / "box.key"
            if key.exists():
                asyncio.run(relay_link.leave_with_key(args.relay, key.read_text().strip()))
            return
    if args.box is not None and not re.fullmatch(r"[a-z][a-z0-9-]{0,19}", args.box):
        ap.error("--box must match [a-z][a-z0-9-]{0,19}")
    try:
        args.lifetime = relay_link.parse_lifetime(args.lifetime)
    except ValueError as e:
        ap.error(str(e))
    # Only a PC that stays joined keeps state: anything shorter lives in a temp folder
    # deleted at exit, takes free ports, and leaves a previous gate alone.
    persistent = not args.box or args.lifetime == "forever"
    if args.app or args.portable:
        pass  # app.prepare chose the folder
    elif args.data_dir:
        set_data(args.data_dir)
    elif not args.box:
        set_data(LOCAL / "mcp-windows-gate")
    elif persistent:
        set_data(LOCAL / "windows-gate" / args.box)
    else:
        set_data(tempfile.mkdtemp(prefix=f"windows-gate-{args.box}-"))
    if not persistent:
        args.port, args.browser_port = free_port(), free_port()

    logging.basicConfig(filename=DATA / "gate.log", level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    if args.replace and persistent:
        replace_previous()
    # Chrome is the laptop's (no --box) or opted into with --chrome.
    wanted = {"mcp-windows", *(["pinchtab"] if not args.box or args.chrome else [])}
    modules = [m for m in (mcp_windows, pinchtab_windows) if m.NAME in wanted and args.only in (None, m.NAME)]
    for port in (m.port(args) for m in modules):
        for _ in range(50):
            with socket.socket() as s:
                try:
                    s.bind(("127.0.0.1", port))
                    break
                except OSError:
                    time.sleep(0.1)
        else:
            tk.Tk().withdraw()
            messagebox.showerror("Windows Gate", f"Port {port} is in use by something other than a previous gate.")
            return

    core = Core(args, Grants(), UI(), KillOnCloseJob())
    core.settings = settings
    if args.box:
        core.grants.prefix = f"g.{args.box}."
    core.backends = [m.Backend(core) for m in modules]
    if args.box:
        version = pathlib.Path(__file__).with_name("VERSION")
        core.link = relay_link.RelayLink(
            args.relay, args.box, args.lifetime,
            {b.relay_name: relay_link.Local(b.port, *b.relay_auth()) for b in core.backends},
            chrome="pinchtab" in wanted, key_file=DATA / "box.key" if persistent else None,
            parent_pid=args.parent_pid, hostname=socket.gethostname(),
            version=version.read_text().strip() if version.exists() else "dev",
            on_code=core.on_code, on_status=core.on_status, on_pause=core.set_paused, state=core.link_state)

    loop = asyncio.new_event_loop()
    stop = asyncio.Event()

    def quit_all():
        if core.link and args.lifetime == "close":
            try:
                core.link.leave().result(5)  # a temporary PC leaves the gate when it quits
            except Exception:
                pass

        def stop_soon():
            stop.set()
        loop.call_soon_threadsafe(stop_soon)
        time.sleep(2)  # let the backends detach (the bridge clears its tab titles)
        icon.stop()
        core.ui.post("quit")

    core.quit = quit_all
    icon, core.refresh_tray = build_tray(core, quit_all)
    core.toast = lambda text: icon.notify(text, "Windows Gate")

    def run_loop():
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(core.run(stop))
        except Exception:
            log.exception("gate crashed")
            core.ui.post("quit")

    threading.Thread(target=run_loop, daemon=True).start()
    threading.Thread(target=icon.run, daemon=True).start()
    core.ui.root.mainloop()
    loop.call_soon_threadsafe(stop.set)
    if not persistent:
        logging.disable(logging.CRITICAL)  # the loop thread may still log; its file is about to go
        logging.shutdown()
        shutil.rmtree(DATA, ignore_errors=True)


if __name__ == "__main__":
    main()


