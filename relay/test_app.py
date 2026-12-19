#!/usr/bin/env python3
"""app.py on Linux: settings, the setup window (a real Tk; run under Xvfb), one instance at a
time, and the update path (fetch, swap, relaunch) against a zip built from this working tree.

    Xvfb :99 &  DISPLAY=:99 uv run --python <python with tkinter> --with aiohttp --with pillow python test_app.py
"""
import asyncio
import io
import json
import pathlib
import sys
import tempfile
import types
import unittest
import zipfile
from unittest import mock

sys.modules["pystray"] = mock.MagicMock()
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import gate  # noqa: E402

sys.modules["gate"] = gate
import app  # noqa: E402


def tree_zip(top="windows-gate-abc"):
    """The repo as codeload serves it: every file under one top folder."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for p in ROOT.rglob("*"):
            rel = p.relative_to(ROOT)
            if p.is_file() and not any(part in (".git", "node_modules", ".wrangler") for part in rel.parts):
                z.write(p, f"{top}/{rel.as_posix()}")
    return buf.getvalue()


class Settings(unittest.TestCase):
    def test_defaults_and_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            s = app.Settings(d)
            self.assertEqual((s.name, s.chrome, s.start_at_login, s.auto_update), (None, False, True, True))
            s.name, s.chrome = "shadow", True
            s.save()
            t = app.Settings(d)
            self.assertEqual((t.name, t.chrome), ("shadow", True))

    def test_default_name_is_a_valid_box_name(self):
        with mock.patch.object(app.socket, "gethostname", return_value="DESKTOP-7F2K_X"):
            self.assertEqual(app.default_name(), "desktop-7f2k-x")
        with mock.patch.object(app.socket, "gethostname", return_value="123"):
            self.assertEqual(app.default_name(), "pc")


class SetupWindow(unittest.TestCase):
    def run_window(self, typed, portable=False):
        s = app.Settings(tempfile.mkdtemp())
        real_tk = app.tk.Tk

        def tk_with_script():
            root = real_tk()

            def fill():
                entry = next(w for w in root.winfo_children() if w.winfo_class() == "TEntry")
                entry.delete(0, "end")
                entry.insert(0, typed)
                root.event_generate("<Return>")
                try:  # a bad name keeps the window open: cancel it
                    root.after(200, root.destroy)
                except app.tk.TclError:  # Join closed it
                    pass
            root.after(300, fill)
            return root

        with mock.patch.object(app.tk, "Tk", tk_with_script):
            ok = app.setup_window(s, portable)
        return ok, s

    def test_join_saves_the_choices(self):
        ok, s = self.run_window("shadow")
        self.assertTrue(ok)
        self.assertEqual(s.name, "shadow")

    def test_a_bad_name_is_refused(self):
        ok, s = self.run_window("Bad Name!")
        self.assertFalse(ok)
        self.assertIsNone(s.name)


class SettingsWindow(unittest.TestCase):
    def test_save_applies_login_and_restarts_for_chrome(self):
        s = app.Settings(tempfile.mkdtemp())
        s.name = "shadow"
        root = app.tk.Tk()
        ui = types.SimpleNamespace(root=root)
        core = types.SimpleNamespace(settings=s, box="shadow")
        login, restarted = [], []

        def click():
            w = next(c for c in root.winfo_children() if c.winfo_class() == "Toplevel")
            boxes = [c for c in w.winfo_children() if c.winfo_class() == "TCheckbutton"]
            boxes[0].invoke()  # Chrome on
            boxes[1].invoke()  # start at sign-in off
            row = [c for c in w.winfo_children() if c.winfo_class() == "Frame"][-1]
            next(b for b in row.winfo_children() if b.cget("text") == "Save").invoke()
            root.after(200, root.destroy)

        with mock.patch.object(app, "set_start_at_login", login.append), \
                mock.patch.object(app, "relaunch", lambda: restarted.append(1)):
            app.settings_window(ui, core)
            root.after(300, click)
            root.mainloop()
        self.assertEqual((s.chrome, s.start_at_login, login, restarted), (True, False, [False], [1]))
        self.assertTrue(json.loads(s.path.read_text())["chrome"])


class OneInstance(unittest.IsolatedAsyncioTestCase):
    async def test_a_second_launch_shows_the_running_window(self):
        with tempfile.TemporaryDirectory() as d:
            gate.set_data(d)
            posted = []
            core = types.SimpleNamespace(ui=types.SimpleNamespace(post=lambda *a: posted.append(a)))
            with mock.patch.object(app, "DATA_DIR", pathlib.Path(d)):
                self.assertFalse(await asyncio.to_thread(app.show_running))
                server = asyncio.ensure_future(app.serve_show(core))
                await asyncio.sleep(0.2)
                self.assertTrue(await asyncio.to_thread(app.show_running))
                server.cancel()
            self.assertEqual(posted[0][0], "window")


class Updates(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        gate.set_data(self.tmp / "data")  # update_loop audits the update there
        self.app_dir = self.tmp / "app"
        self.app_dir.mkdir()
        (self.app_dir / "VERSION").write_text("old000000000")
        (self.app_dir / "REF").write_text("main")
        zbytes = tree_zip()
        self.patches = [mock.patch.object(app, "APP", self.app_dir), mock.patch.object(app, "INSTALL", self.tmp),
                        mock.patch.object(app.urllib.request, "urlopen", lambda req, timeout=0: io.BytesIO(zbytes))]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_install_update_swaps_in_the_new_files(self):
        app.install_update("abcdef1234567890")
        names = {p.name for p in self.app_dir.iterdir()}
        self.assertTrue({"gate.py", "app.py", "relay_link.py", "mcp_windows.py", "pinchtab_windows.py",
                         "gate.py.lock", "windows-gate.ico", "VERSION", "REF"} <= names)
        self.assertNotIn("README.md", names)
        self.assertEqual((self.app_dir / "VERSION").read_text(), "abcdef123456")
        self.assertEqual((self.tmp / "app.old" / "VERSION").read_text(), "old000000000")
        self.assertTrue((self.tmp / "uninstall.ps1").exists())

    async def run_loop(self, sha, grants):
        notices, relaunched = [], []
        core = types.SimpleNamespace(settings=types.SimpleNamespace(auto_update=True),
                                     grants=types.SimpleNamespace(snapshot=lambda: grants),
                                     ui=types.SimpleNamespace(post=lambda *a: notices.append(a)))
        now = asyncio.Event()
        now.set()
        with mock.patch.object(app, "latest_sha", lambda ref: sha), \
                mock.patch.object(app, "commit_title", lambda sha: "Make it better"), \
                mock.patch.object(app, "relaunch", lambda: relaunched.append(1)), \
                mock.patch.object(app, "CHECK_EVERY", 0.1):
            task = asyncio.ensure_future(app.update_loop(core, now))
            await asyncio.sleep(0.5)
            task.cancel()
        return notices, relaunched

    async def test_up_to_date_says_so(self):
        notices, relaunched = await self.run_loop("old000000000" + "0" * 28, [])
        self.assertIn("up to date", notices[0][1])
        self.assertEqual(relaunched, [])

    async def test_a_new_version_installs_and_relaunches(self):
        notices, relaunched = await self.run_loop("abcdef1234567890" + "0" * 24, [])
        self.assertEqual(relaunched, [1])
        self.assertEqual((self.app_dir / "VERSION").read_text(), "abcdef123456")
        self.assertIn("Updating Windows Gate to abcdef1", notices[0][1])

    def announced(self, note):
        (gate.DATA / app.UPDATED).write_text(json.dumps(note))
        shown, toasts = [], []
        core = types.SimpleNamespace(ui=types.SimpleNamespace(post=lambda *a: shown.append(a[1])), toast=toasts.append)
        app.announce_update(core)
        self.assertFalse((gate.DATA / app.UPDATED).exists())
        return shown, toasts

    def test_the_restarted_copy_says_what_it_updated_to(self):
        note = {"from": "old000000000", "to": "abcdef123456", "title": "Make it better"}
        self.assertEqual(self.announced({**note, "manual": True}),
                         (["Windows Gate updated to abcdef1 (was old0000): Make it better"], []))
        self.assertEqual(self.announced({**note, "manual": False}),
                         ([], ["Windows Gate updated to abcdef1 (was old0000): Make it better"]))

    def test_a_deleted_branch_falls_back_to_main(self):
        def latest(branch):
            if branch != "main":
                raise app.urllib.error.HTTPError("u", 422, "No commit found", {}, None)
            return "f" * 40
        with mock.patch.object(app, "latest_sha", latest):
            self.assertEqual(app.newest("desktop-app"), ("main", "f" * 40))

    async def test_no_update_while_a_grant_is_live(self):
        notices, relaunched = await self.run_loop("abcdef1234567890" + "0" * 24, ["a live grant"])
        self.assertEqual(relaunched, [])
        self.assertEqual((self.app_dir / "VERSION").read_text(), "old000000000")


if __name__ == "__main__":
    unittest.main(verbosity=2)
