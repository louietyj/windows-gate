"""Windows Gate as installed desktop software (install.ps1): where it lives, its settings,
the setup and Settings windows, starting at sign-in, one instance at a time, and updates.

    %LOCALAPPDATA%\\Programs\\WindowsGate\\   uv\\ (pinned uv), app\\ (these files + VERSION, REF), uninstall.ps1
    %LOCALAPPDATA%\\WindowsGate\\             settings.json, box.key, logs, audit.jsonl
"""
import asyncio
import json
import logging
import pathlib
import re
import shutil
import socket
import subprocess
import tempfile
import tkinter as tk
import urllib.error
import urllib.request
import zipfile
from tkinter import ttk

import gate

log = logging.getLogger("gate.app")
REPO = "louietyj/windows-gate"
APP = pathlib.Path(__file__).resolve().parent
INSTALL = APP.parent
UV_DIR = INSTALL / "uv"
DATA_DIR = gate.LOCAL / "WindowsGate"
NAME_RE = r"[a-z][a-z0-9-]{0,19}"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "Windows Gate"
CHECK_EVERY = 6 * 3600
UPDATED = "updated.json"  # left by an update for the restarted copy to announce
APP_FILES = re.compile(r"^[^/]+/([A-Za-z0-9_]+\.py|gate\.py\.lock|windows-gate\.ico|uninstall\.ps1)$")


def version():
    v = APP / "VERSION"
    return v.read_text().strip() if v.exists() else "dev"


def ref():
    r = APP / "REF"
    return r.read_text().strip() if r.exists() else "main"


def launch_command(restart=False):
    cmd = [str(UV_DIR / "uvw.exe"), "run", "--locked", "--script", str(APP / "gate.py"), "--app"]
    return cmd + (["--restart"] if restart else [])


def relaunch():
    """Start a fresh copy, outside this one's job object, which then replaces this one. Never
    from app\\: Windows can't rename a folder that a process has as its working directory."""
    subprocess.Popen(launch_command(restart=True), cwd=INSTALL, close_fds=True,
                     creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP)


def default_name():
    name = re.sub(r"[^a-z0-9-]", "-", socket.gethostname().lower())
    return re.sub(r"^[^a-z]+", "", name)[:20] or "pc"


class Settings:
    FIELDS = {"name": None, "chrome": False, "start_at_login": True, "auto_update": True}

    def __init__(self, folder):
        self.path = pathlib.Path(folder) / "settings.json"
        saved = json.loads(self.path.read_text()) if self.path.exists() else {}
        for k, default in self.FIELDS.items():
            setattr(self, k, saved.get(k, default))

    def save(self):
        self.path.write_text(json.dumps({k: getattr(self, k) for k in self.FIELDS}, indent=1))


def set_start_at_login(on):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
        if on:
            winreg.SetValueEx(key, RUN_VALUE, 0, winreg.REG_SZ, subprocess.list2cmdline(launch_command()))
        else:
            try:
                winreg.DeleteValue(key, RUN_VALUE)
            except FileNotFoundError:
                pass


# --------------------------------------------------------------------------- windows

def _center(w):
    w.update_idletasks()
    w.geometry(f"+{(w.winfo_screenwidth() - w.winfo_width()) // 2}+{(w.winfo_screenheight() - w.winfo_height()) // 3}")


def setup_window(settings, portable):
    """First launch: choose this PC's name and options. Returns False if Louie cancels."""
    root = tk.Tk()
    gate.set_window_icon(root)
    root.title("Windows Gate: set up this PC")
    root.attributes("-topmost", True)
    root.resizable(False, False)
    pad = {"padx": 16, "anchor": "w"}
    tk.Label(root, text="Set up Windows Gate", font=("Segoe UI", 13, "bold")).pack(pady=(14, 2), **pad)
    tk.Label(root, text=("Runs until you quit it, then this PC leaves the gate." if portable else
                         "Cloud Claude can ask to use this PC; you approve every request here."),
             font=("Segoe UI", 9), fg="#555").pack(**pad)
    tk.Label(root, text="Name for this PC", font=("Segoe UI", 10)).pack(pady=(12, 0), **pad)
    name = tk.StringVar(value=settings.name or default_name())
    entry = ttk.Entry(root, textvariable=name, width=30, font=("Segoe UI", 11))
    entry.pack(**pad)
    err = tk.Label(root, text="", font=("Segoe UI", 9), fg="#c0392b")
    err.pack(**pad)
    chrome = tk.BooleanVar(value=settings.chrome)
    ttk.Checkbutton(root, text="Let Claude use Chrome on this PC (your logins)", variable=chrome).pack(**pad)
    login = tk.BooleanVar(value=settings.start_at_login)
    update = tk.BooleanVar(value=settings.auto_update)
    if not portable:
        ttk.Checkbutton(root, text="Start Windows Gate when I sign in", variable=login).pack(**pad)
        ttk.Checkbutton(root, text="Update automatically", variable=update).pack(**pad)
    done = {"ok": False}

    def ok(_=None):
        n = name.get().strip().lower()
        if not re.fullmatch(NAME_RE, n):
            err.configure(text="Lowercase letters, digits and dashes; start with a letter; at most 20.")
            return
        settings.name, settings.chrome = n, chrome.get()
        settings.start_at_login, settings.auto_update = login.get(), update.get()
        done["ok"] = True
        root.destroy()

    row = tk.Frame(root)
    row.pack(fill="x", padx=16, pady=14)
    ttk.Button(row, text="Cancel", command=root.destroy).pack(side="right")
    ttk.Button(row, text="Join", command=ok).pack(side="right", padx=8)
    root.bind("<Return>", ok)
    _center(root)
    entry.focus_force()
    root.mainloop()
    return done["ok"]


def settings_window(ui, core):
    s = core.settings
    w = tk.Toplevel(ui.root)
    w.title("Windows Gate: settings")
    w.attributes("-topmost", True)
    w.resizable(False, False)
    pad = {"padx": 16, "anchor": "w"}
    tk.Label(w, text=f'This PC: "{core.box}"', font=("Segoe UI", 11, "bold")).pack(pady=(14, 0), **pad)
    tk.Label(w, text="To rename it, choose Leave in the tray, then open Windows Gate again.",
             font=("Segoe UI", 9), fg="#555").pack(**pad)
    chrome, login, update = (tk.BooleanVar(value=v) for v in (s.chrome, s.start_at_login, s.auto_update))
    ttk.Checkbutton(w, text="Let Claude use Chrome on this PC (restarts the gate)", variable=chrome).pack(pady=(10, 0), **pad)
    ttk.Checkbutton(w, text="Start Windows Gate when I sign in", variable=login).pack(**pad)
    ttk.Checkbutton(w, text="Update automatically", variable=update).pack(**pad)
    tk.Label(w, text=f"Version {version()} ({ref()})", font=("Segoe UI", 9), fg="#555").pack(pady=(8, 0), **pad)

    def save():
        restart = chrome.get() != s.chrome
        s.chrome, s.start_at_login, s.auto_update = chrome.get(), login.get(), update.get()
        s.save()
        set_start_at_login(s.start_at_login)
        w.destroy()
        if restart:
            relaunch()

    row = tk.Frame(w)
    row.pack(fill="x", padx=16, pady=14)
    ttk.Button(row, text="Cancel", command=w.destroy).pack(side="right")
    ttk.Button(row, text="Save", command=save).pack(side="right", padx=8)
    _center(w)
    w.lift()


# --------------------------------------------------------------------------- one instance

def show_running():
    """If the app is already running, ask it to open its window. True if it answered."""
    try:
        port = int((DATA_DIR / "ui.port").read_text())
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            s.sendall(b"show\n")
            return s.recv(3) == b"ok\n"
    except (OSError, ValueError):
        return False


async def serve_show(core):
    async def handle(reader, writer):
        if (await reader.readline()).strip() == b"show":
            core.ui.post("window", core)
            writer.write(b"ok\n")
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    (gate.DATA / "ui.port").write_text(str(server.sockets[0].getsockname()[1]))
    async with server:
        await server.serve_forever()


# --------------------------------------------------------------------------- updates

def latest_sha(branch):
    req = urllib.request.Request(f"https://api.github.com/repos/{REPO}/commits/{branch}",
                                 headers={"Accept": "application/vnd.github.sha", "User-Agent": "windows-gate"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode().strip()


def commit_title(sha):
    """The commit's first line, for the "updated" message; empty if GitHub won't say."""
    try:
        req = urllib.request.Request(f"https://api.github.com/repos/{REPO}/commits/{sha}",
                                     headers={"Accept": "application/vnd.github+json", "User-Agent": "windows-gate"})
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)["commit"]["message"].splitlines()[0]
    except Exception:
        return ""


def newest(branch):
    """(branch, sha) to update to. A branch that is gone (merged, deleted) falls back to main."""
    try:
        return branch, latest_sha(branch)
    except urllib.error.HTTPError as e:
        if branch == "main" or e.code not in (404, 422):
            raise
        return "main", latest_sha("main")


def fetch(sha, dest, branch):
    """This repo's app files at one commit, into dest (replaced)."""
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    with tempfile.TemporaryFile() as tmp:
        req = urllib.request.Request(f"https://codeload.github.com/{REPO}/zip/{sha}", headers={"User-Agent": "windows-gate"})
        with urllib.request.urlopen(req, timeout=60) as r:
            shutil.copyfileobj(r, tmp)
        with zipfile.ZipFile(tmp) as z:
            for name in z.namelist():
                m = APP_FILES.match(name)
                if m:
                    (dest / m.group(1)).write_bytes(z.read(name))
    if not (dest / "gate.py").exists():
        raise RuntimeError(f"no gate.py in {REPO}@{sha}")
    (dest / "VERSION").write_text(sha[:12])
    (dest / "REF").write_text(branch)


def install_update(sha, branch="main"):
    """Swap app\\ for the new files; the old copy stays as app.old until the next update."""
    new, old = INSTALL / "app.new", INSTALL / "app.old"
    fetch(sha, new, branch)
    if (new / "uninstall.ps1").exists():
        shutil.move(str(new / "uninstall.ps1"), INSTALL / "uninstall.ps1")
    shutil.rmtree(old, ignore_errors=True)
    APP.rename(old)
    try:
        new.rename(APP)
    except OSError:
        old.rename(APP)
        raise


def announce_update(core):
    """After an update's restart, say what it updated to: a window if Louie asked for it,
    else a tray notification."""
    path = gate.DATA / UPDATED
    try:
        note = json.loads(path.read_text())
    except (OSError, ValueError):
        return
    path.unlink(missing_ok=True)
    text = f"Windows Gate updated to {note['to'][:7]} (was {note['from'][:7]})" + (f": {note['title']}" if note.get("title") else ".")
    if note.get("manual"):
        core.ui.post("notice", text)
    else:
        core.toast(text)


async def update_loop(core, check_now):
    """Check every few hours (and when asked); install only while no grant is live."""
    try:
        await asyncio.wait_for(check_now.wait(), 120)
    except asyncio.TimeoutError:
        pass
    while True:
        forced = check_now.is_set()
        check_now.clear()
        try:
            if core.settings.auto_update or forced:
                branch, sha = await asyncio.to_thread(newest, ref())
                if sha[:12] == version():
                    if forced:
                        core.ui.post("notice", f"Windows Gate is up to date ({version()}).")
                else:
                    if forced:
                        core.ui.post("notice", f"Updating Windows Gate to {sha[:7]}; it restarts "
                                     + ("once the open grant ends." if core.grants.snapshot() else "in a moment."))
                    while core.grants.snapshot():
                        await asyncio.sleep(60)
                    gate.audit(event="updating", old=version(), new=sha[:12], branch=branch)
                    note = {"from": version(), "to": sha[:12], "title": await asyncio.to_thread(commit_title, sha),
                            "manual": forced}
                    await asyncio.to_thread(install_update, sha, branch)
                    (gate.DATA / UPDATED).write_text(json.dumps(note))
                    relaunch()
                    return
        except Exception as e:
            log.warning("update check failed: %r", e)
            if forced:
                core.ui.post("notice", f"Couldn't check for updates: {e}")
        try:
            await asyncio.wait_for(check_now.wait(), CHECK_EVERY)
        except asyncio.TimeoutError:
            pass


# --------------------------------------------------------------------------- startup

def prepare(args):
    """Fill args from the saved settings (asking on first launch). None means: exit now."""
    if args.portable:
        gate.set_data(tempfile.mkdtemp(prefix="windows-gate-"))
    else:
        gate.set_data(DATA_DIR)
        # Opened again while running: show the running one's window, like any app.
        if not args.restart and not args.leave and show_running():
            return None
    settings = Settings(gate.DATA)
    if args.leave:
        return settings
    if not settings.name:
        if not setup_window(settings, args.portable):
            return None
        settings.save()
    if not args.portable:
        set_start_at_login(settings.start_at_login)
        if (UV_DIR / "uvx.exe").exists():
            args.uvx = str(UV_DIR / "uvx.exe")
    args.box, args.chrome = settings.name, settings.chrome
    args.lifetime = "close" if args.portable else "forever"
    args.tunnel = ""
    return settings
