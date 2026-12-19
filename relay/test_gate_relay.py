#!/usr/bin/env python3
"""The real gate (gate.py's Grants and Core, mcp_windows.py's Backend) behind the relay,
on Linux: Tk, pystray and Pillow are stubbed, the approval dialog answers from the
test, and a fake windows-mcp stands in for the real one.

    npx wrangler dev --port 8787 --var CONNECTOR_BEARER:test --var BROWSER_KEY:bk \
        --var RELAY_SECRET:rs --var DEV_OWNER:owner@example.com     # in another shell
    python test_gate_relay.py [http://127.0.0.1:8787]
"""
import argparse
import asyncio
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

for name in ("tkinter", "tkinter.ttk", "tkinter.messagebox", "pystray", "PIL", "PIL.Image", "PIL.ImageDraw"):
    sys.modules[name] = mock.MagicMock()

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import gate  # noqa: E402

sys.modules["gate"] = gate
import mcp_windows  # noqa: E402
import relay_link  # noqa: E402
import test_relay as tr  # noqa: E402
from aiohttp import web  # noqa: E402

tr.BASE = sys.argv.pop(1) if len(sys.argv) > 1 else tr.BASE


class FakeUI:
    def __init__(self):
        self.answer = True
        self.asked = []

    async def ask(self, heading, purpose, origin, note, hold, code=""):
        self.asked.append((heading, purpose, origin))
        return self.answer

    def post(self, *cmd):
        pass


async def fake_windows_mcp(port, key):
    """Answers like windows-mcp: SSE for tools/list, JSON for calls, Bearer required."""
    async def handle(request):
        if request.headers.get("Authorization") != f"Bearer {key}":
            return web.Response(status=401)
        msg = await request.json()
        if msg["method"] == "tools/list":
            body = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [
                {"name": "Screenshot", "inputSchema": {"type": "object", "properties": {}}}]}})
            return web.Response(text=f"event: message\ndata: {body}\n\n", content_type="text/event-stream")
        args = msg["params"].get("arguments", {})
        return web.json_response({"jsonrpc": "2.0", "id": msg["id"], "result": {
            "content": [{"type": "text", "text": json.dumps({"ran": msg["params"]["name"], "args": args})}],
            "isError": False, "resultType": "complete"}})

    app = web.Application()
    app.router.add_post("/mcp", handle)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", port).start()
    return runner


class GateBehindRelay(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        gate.set_data(self.tmp.name)
        self.box = tr.rand_name("g")
        ap = argparse.ArgumentParser()
        mcp_windows.add_args(ap)
        args = ap.parse_args([])
        args.port, args.box, args.relay, args.tunnel = gate.free_port(), self.box, tr.BASE, ""
        self.ui = FakeUI()
        core = gate.Core(args, gate.Grants(), self.ui, types.SimpleNamespace(add=lambda pid: None))
        core.grants.prefix = f"g.{self.box}."
        self.backend = mcp_windows.Backend(core)
        core.backends = [self.backend]
        self.codes = asyncio.Queue()
        core.link = relay_link.RelayLink(
            tr.BASE, self.box, "forever", {"mcp": relay_link.Local(self.backend.port, *self.backend.relay_auth())},
            hostname="GATE-TEST", on_code=lambda c, u, e: self.codes.put_nowait(c), on_status=lambda t: None,
            state=core.link_state)
        self.core = core

        async def fake_supervise(name, argv, job):
            self.fake = await fake_windows_mcp(self.backend.inner_port, self.backend.inner_key)
            await asyncio.Event().wait()

        self.stop = asyncio.Event()
        with mock.patch.object(mcp_windows, "supervise", fake_supervise):
            self.backend_task = asyncio.ensure_future(self.backend.run(self.stop))
            await asyncio.sleep(0.3)
        self.link_task = asyncio.ensure_future(core.link.run())
        code = await asyncio.wait_for(self.codes.get(), 15)
        await tr.decide(code, "approve", self.box)
        for _ in range(100):
            if core.link.status.startswith("connected") and core.link.tools:
                break
            await asyncio.sleep(0.1)
        else:
            raise AssertionError(f"not connected: {core.link.status}, tools {core.link.tools}")

    async def asyncTearDown(self):
        await tr.http("POST", "/boxes/remove", tr.aiohttp.FormData({"name": self.box}), {"Origin": tr.BASE})
        self.link_task.cancel()
        self.stop.set()
        await asyncio.sleep(0.2)
        await self.fake.cleanup()
        self.tmp.cleanup()

    async def test_tools_list_comes_from_the_gate(self):
        _, body = await tr.rpc("tools/list")
        tools = {t["name"]: t for t in body["result"]["tools"]}
        self.assertIn("Screenshot", tools)
        self.assertIn("_grant", tools["Screenshot"]["inputSchema"]["required"])
        self.assertIn("box", tools["RequestGrant"]["inputSchema"]["required"])
        self.assertIn("ReleaseGrant", tools)

    async def test_grant_then_call_then_release(self):
        err, text = await tr.call("Screenshot", {"_grant": f"g.{self.box}.made-up"})
        self.assertTrue(err)
        self.assertIn("No valid grant", text)

        err, text = await tr.call("RequestGrant", {"purpose": "look at the screen", "box": self.box})
        self.assertFalse(err, text)
        gid = text.split("Grant: ")[1].split()[0]
        self.assertTrue(gid.startswith(f"g.{self.box}."))
        heading, purpose, origin = self.ui.asked[-1]
        self.assertIn(f"({self.box})", heading)
        self.assertIn("via ", origin)

        err, text = await tr.call("Screenshot", {"_grant": gid})
        self.assertFalse(err, text)
        self.assertEqual(json.loads(text), {"ran": "Screenshot", "args": {}})

        err, text = await tr.call("ReleaseGrant", {"_grant": gid})
        self.assertIn("released", text)
        err, text = await tr.call("Screenshot", {"_grant": gid})
        self.assertTrue(err)

    async def test_denied(self):
        self.ui.answer = False
        err, text = await tr.call("RequestGrant", {"purpose": "x", "box": self.box})
        self.assertTrue(err)
        self.assertIn(f'denied the grant on the PC "{self.box}"', text)

    async def test_state_reaches_the_boxes_page(self):
        await tr.call("RequestGrant", {"purpose": "x", "box": self.box})
        await asyncio.sleep(0.3)
        _, page = await tr.http("GET", "/boxes")
        row = page.split(f"<b>{self.box}</b>")[1].split("</tr>")[0]
        self.assertIn("<td>1</td>", row)


if __name__ == "__main__":
    unittest.main(verbosity=2)
