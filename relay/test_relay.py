#!/usr/bin/env python3
"""End-to-end tests for the relay: a real RelayLink (../relay_link.py) and a fake
backend standing in for the gate's listeners, against a running copy of the Worker.

    npx wrangler dev --port 8787 --var CONNECTOR_BEARER:test --var BROWSER_KEY:bk \
        --var RELAY_SECRET:rs --var DEV_OWNER:owner@example.com     # in another shell
    python test_relay.py [http://127.0.0.1:8787]

Every test uses its own box names, so they don't disturb each other.
"""
import asyncio
import hashlib
import json
import random
import string
import sys
import unittest
from pathlib import Path

import aiohttp
from aiohttp import web

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import relay_link  # noqa: E402

BASE = sys.argv.pop(1) if __name__ == "__main__" and len(sys.argv) > 1 else "http://127.0.0.1:8787"
BEARER, BROWSER_KEY = "test", "bk"
LOCAL_BEARER, LOCAL_KEY = "local-bearer", "local-key"
BIG = 5 * 1024 * 1024
UA = {"User-Agent": "windows-gate-relay-test/1"}


def rand_name(prefix="t"):
    return prefix + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(6))


class FakeBox:
    """The gate's two listeners, reduced to what the relay needs to show."""

    TOOLS = [{"name": "RequestGrant", "inputSchema": {"type": "object", "properties": {
                 "purpose": {"type": "string"}, "box": {"type": "string"}}, "required": ["purpose", "box"]}},
             {"name": "Screenshot", "inputSchema": {"type": "object", "properties": {"_grant": {"type": "string"}}}}]

    async def start(self):
        app = web.Application(client_max_size=64 * 1024 * 1024)
        app.router.add_post("/mcp", self.mcp)
        app.router.add_route("*", "/{tail:.*}", self.chrome)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        await self.runner.cleanup()

    async def mcp(self, request):
        msg = await request.json()
        auth = request.headers.get("Authorization")
        if msg["method"] == "tools/list":
            body = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": self.TOOLS}})
            return web.Response(text=f"event: message\ndata: {body}\n\n", content_type="text/event-stream")
        args = msg["params"].get("arguments", {})
        name = msg["params"]["name"]
        if name == "Big":
            text = "x" * BIG
        elif name == "Broken":
            resp = web.StreamResponse(headers={"Content-Type": "application/json"})
            await resp.prepare(request)
            await resp.write(b'{"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "par')
            raise ConnectionResetError("backend died mid-body")
        else:
            text = json.dumps({"tool": name, "args": args, "auth": auth, "mcp_name": request.headers.get("Mcp-Name"),
                               "ip": request.headers.get("Cf-Connecting-Ip")})
        return web.json_response({"jsonrpc": "2.0", "id": msg["id"],
                                  "result": {"content": [{"type": "text", "text": text}], "isError": False,
                                             "resultType": "complete"}})

    async def chrome(self, request):
        body = await request.read()
        out = {"path": request.path_qs, "method": request.method, "key": request.headers.get("X-Gate-Key"),
               "auth": request.headers.get("Authorization"), "len": len(body)}
        if request.path == "/grant" and request.method == "POST":
            out["request_id"] = f"r.{request.app.get('box', 'x')}.abc123"
        return web.json_response(out)


class Box:
    """A RelayLink plus FakeBox, joined and approved through the real pages."""

    def __init__(self, name, lifetime="forever", chrome=True):
        self.name, self.lifetime, self.chrome = name, lifetime, chrome
        self.chrome_at_join = chrome  # what the join request says; the backends say what the PC really offers
        self.codes = asyncio.Queue()
        self.ended = None

    async def start(self, approve=True, approve_as=None, replace=False):
        self.fake = await FakeBox().start()
        locals_ = {"mcp": relay_link.Local(self.fake.port, "Authorization", f"Bearer {LOCAL_BEARER}")}
        if self.chrome:
            locals_["chrome"] = relay_link.Local(self.fake.port, "X-Gate-Key", LOCAL_KEY)
        self.link = relay_link.RelayLink(BASE, self.name, self.lifetime, locals_, chrome=self.chrome_at_join,
                                         hostname="TEST-PC", version="test",
                                         on_code=lambda c, u, e: self.codes.put_nowait(c))
        self.task = asyncio.ensure_future(self._run())
        getter = asyncio.ensure_future(self.codes.get())
        await asyncio.wait({getter, self.task}, timeout=15, return_when=asyncio.FIRST_COMPLETED)
        if not getter.done():
            getter.cancel()
            crash = self.task.exception() if self.task.done() else None
            raise AssertionError(f"no join code: {self.ended or crash or self.link.status}")
        code = getter.result()
        if approve is None:
            return code
        await decide(code, "approve" if approve else "deny", approve_as or self.name, replace)
        if approve:
            await self.wait_online()
        return code

    async def _run(self):
        try:
            await self.link.run()
        except relay_link.Ended as e:
            self.ended = str(e)

    async def wait_online(self):
        for _ in range(100):
            if self.link.status.startswith("connected"):
                return
            await asyncio.sleep(0.1)
        raise AssertionError(f"box never connected: {self.link.status}")

    async def stop(self):
        self.task.cancel()
        try:
            await self.task
        except (asyncio.CancelledError, Exception):
            pass
        await self.fake.stop()


async def http(method, path, body=None, headers=None, raw=False):
    h = {**UA, **(headers or {})}
    async with aiohttp.ClientSession() as s:
        async with s.request(method, BASE + path, data=body, headers=h, allow_redirects=False) as r:
            data = await r.read()
            if raw:
                return r.status, data, r.headers
            try:
                return r.status, json.loads(data)
            except ValueError:
                return r.status, data.decode(errors="replace")


async def rpc(method, params=None, bearer=BEARER, mcp_name=None):
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
         "Mcp-Method": method, "Mcp-Protocol-Version": "2026-07-28"}
    if bearer:
        h["Authorization"] = f"Bearer {bearer}"
    if mcp_name:
        h["Mcp-Name"] = mcp_name
    return await http("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params or {}}), h)


async def call(tool, args):
    status, body = await rpc("tools/call", {"name": tool, "arguments": args}, mcp_name=tool)
    assert status == 200, (status, body)
    r = body["result"]
    return r["isError"], r["content"][0]["text"]


async def decide(code, decision, name, replace=False):
    form = {"code": code, "decision": decision, "as": name, "replace": "1" if replace else ""}
    return await http("POST", "/approve/decide", aiohttp.FormData(form), {"Origin": BASE})


async def browser(method, path, bearer=None, body=None):
    h = {"X-Gate-Key": BROWSER_KEY}
    if bearer:
        h["Authorization"] = f"Bearer {bearer}"
    return await http(method, "/browser" + path, body, h)


class Relay(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.boxes = []

    async def asyncTearDown(self):
        for b in self.boxes:
            await b.stop()

    async def joined(self, **kw):
        b = Box(rand_name(), **kw)
        self.boxes.append(b)
        await b.start()
        return b

    # --- front door

    async def test_credentials_are_checked(self):
        self.assertEqual((await rpc("tools/list", bearer="wrong"))[0], 401)
        self.assertEqual((await rpc("tools/list", bearer=None))[0], 401)
        self.assertEqual((await http("GET", "/browser/boxes", headers={"X-Gate-Key": "wrong"}))[0], 401)
        status, _ = await http("GET", "/box/connect", headers={"Upgrade": "websocket", "Connection": "Upgrade",
                                                                "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                                                                "Authorization": "Box wgb1.forged.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA"})
        self.assertEqual(status, 403)
        status, _ = await http("POST", "/approve/decide", aiohttp.FormData({"code": "x"}), {"Origin": "https://evil.example"})
        self.assertEqual(status, 403)

    async def test_discover_and_tools_without_a_box(self):
        status, body = await rpc("server/discover")
        self.assertEqual(body["result"]["supportedVersions"], ["2026-07-28"])
        self.assertEqual(body["result"]["resultType"], "complete")
        status, body = await rpc("tools/list")
        names = [t["name"] for t in body["result"]["tools"]]
        self.assertEqual(names[0], "ListBoxes")
        rg = next(t for t in body["result"]["tools"] if t["name"] == "RequestGrant")
        self.assertIn("box", rg["inputSchema"]["required"])

    # --- joining

    async def test_join_list_and_tools_from_the_box(self):
        b = await self.joined()
        err, text = await call("ListBoxes", {})
        self.assertFalse(err)
        self.assertRegex(text, rf"{b.name}\s+online")
        for _ in range(50):
            _, body = await rpc("tools/list")
            names = [t["name"] for t in body["result"]["tools"]]
            if "Screenshot" in names:
                break
            await asyncio.sleep(0.2)
        self.assertIn("Screenshot", names)
        rg = next(t for t in body["result"]["tools"] if t["name"] == "RequestGrant")
        self.assertEqual(sorted(rg["inputSchema"]["required"]), ["box", "purpose"])

    async def test_deny(self):
        b = Box(rand_name())
        self.boxes.append(b)
        await b.start(approve=False)
        await asyncio.wait_for(b.task, 10)
        self.assertIn("denied", b.ended)

    async def test_unknown_code_finds_nothing(self):
        status, page = await http("POST", "/approve", aiohttp.FormData({"code": "AAAA-AAAA"}), {"Origin": BASE})
        self.assertIn("No PC is waiting", page)

    async def test_name_clash_offers_a_free_name(self):
        a = await self.joined()
        b = Box(a.name)
        self.boxes.append(b)
        code = await b.start(approve=None)
        status, page = await http("POST", "/approve", aiohttp.FormData({"code": code}), {"Origin": BASE})
        self.assertIn(f"{a.name}-2", page)
        await decide(code, "approve", f"{a.name}-2")
        await b.wait_online()
        self.assertEqual(b.link.box, f"{a.name}-2")

    async def test_replace_ends_the_old_box(self):
        a = await self.joined()
        b = Box(a.name)
        self.boxes.append(b)
        await b.start(approve_as=a.name, replace=True)
        await asyncio.wait_for(a.task, 10)
        self.assertIn("replaced by a new join", a.ended)

    async def test_remove_from_the_page(self):
        b = await self.joined()
        status, _ = await http("POST", "/boxes/remove", aiohttp.FormData({"name": b.name}), {"Origin": BASE})
        self.assertEqual(status, 303)
        await asyncio.wait_for(b.task, 10)
        self.assertIn("removed", b.ended)
        err, text = await call("RequestGrant", {"purpose": "x", "box": b.name})
        self.assertTrue(err)
        self.assertIn("No PC named", text)

    async def test_same_key_twice_replaces_the_first_connection(self):
        a = await self.joined()
        twin = relay_link.RelayLink(BASE, a.name, "forever", a.link.locals, hostname="TWIN")
        twin.key = a.link.key
        t = asyncio.ensure_future(twin.run())
        try:
            await asyncio.wait_for(a.task, 10)
            self.assertIn("another copy", a.ended)
        finally:
            t.cancel()

    async def test_leave(self):
        b = await self.joined()
        await asyncio.wrap_future(b.link.leave())
        for _ in range(50):
            _, text = await call("ListBoxes", {})
            if b.name not in text:
                break
            await asyncio.sleep(0.1)
        self.assertNotIn(b.name, text)

    async def test_the_uninstaller_can_leave_with_just_the_key(self):
        b = await self.joined()
        await relay_link.leave_with_key(BASE, b.link.key)
        _, text = await call("ListBoxes", {})
        self.assertNotIn(b.name, text)

    async def test_chrome_follows_what_the_pc_reports(self):
        b = Box(rand_name(), chrome=True)
        self.boxes.append(b)
        b.chrome_at_join = False
        await b.start()
        _, body = await browser("GET", "/gate/status")
        self.assertIn(b.name, [x["name"] for x in body["boxes"]])

    async def test_box_leaves_when_its_window_closes(self):
        proc = await asyncio.create_subprocess_exec("sleep", "3")
        b = Box(rand_name(), lifetime="close")
        self.boxes.append(b)
        b_start = b.start()
        await b_start
        b.link.parent_pid = proc.pid
        await proc.wait()
        await asyncio.wait_for(b.task, 10)
        self.assertIn("window was closed", b.ended)
        _, text = await call("ListBoxes", {})
        self.assertNotIn(b.name, text)

    async def test_box_leaves_when_idle(self):
        b = await self.joined()
        b.link.lifetime = "idle:3"  # the hub only accepts a minute or more; the box side is what's under test
        await asyncio.wait_for(b.task, 10)
        self.assertIn("no calls for", b.ended)

    # --- MCP routing

    async def test_request_grant_needs_a_known_online_box(self):
        err, text = await call("RequestGrant", {"purpose": "x"})
        self.assertTrue(err)
        self.assertIn("`box` is required", text)
        err, text = await call("RequestGrant", {"purpose": "x", "box": "nosuchbox"})
        self.assertTrue(err)
        self.assertIn('No PC named "nosuchbox"', text)

    async def test_request_grant_reaches_the_box_with_its_own_credential(self):
        b = await self.joined()
        err, text = await call("RequestGrant", {"purpose": "look", "box": b.name})
        self.assertFalse(err)
        echo = json.loads(text)
        self.assertEqual(echo["auth"], f"Bearer {LOCAL_BEARER}")
        self.assertEqual(echo["args"]["box"], b.name)
        self.assertEqual(echo["mcp_name"], "RequestGrant")

    async def test_calls_route_by_grant_prefix(self):
        a, b = await self.joined(), await self.joined()
        err, text = await call("Screenshot", {"_grant": f"g.{b.name}.zzz"})
        self.assertFalse(err)
        self.assertEqual(json.loads(text)["args"]["_grant"], f"g.{b.name}.zzz")
        err, text = await call("Screenshot", {})
        self.assertTrue(err)
        self.assertIn("RequestGrant", text)

    async def test_big_response_passes_through_whole(self):
        b = await self.joined()
        err, text = await call("Big", {"_grant": f"g.{b.name}.x"})
        self.assertFalse(err)
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), hashlib.sha256(b"x" * BIG).hexdigest())

    async def test_big_request_passes_through_whole(self):
        b = await self.joined()
        err, text = await call("Type", {"_grant": f"g.{b.name}.x", "text": "y" * BIG})
        self.assertFalse(err)
        self.assertEqual(len(json.loads(text)["args"]["text"]), BIG)

    async def test_too_big_request_is_refused(self):
        status, body = await http("POST", "/mcp", b"x" * (17 * 1024 * 1024),
                                  {"Authorization": f"Bearer {BEARER}", "Content-Type": "application/json"})
        self.assertEqual(body["error"]["message"], "request too large")

    async def test_box_dying_mid_body_is_not_a_clean_answer(self):
        b = await self.joined()
        with self.assertRaises((aiohttp.ClientPayloadError, aiohttp.ServerDisconnectedError, AssertionError, ValueError)):
            await call("Broken", {"_grant": f"g.{b.name}.x"})

    async def test_notifications_get_202(self):
        h = {"Authorization": f"Bearer {BEARER}", "Content-Type": "application/json"}
        status, _ = await http("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}), h)
        self.assertEqual(status, 202)

    # --- Chrome tier

    async def test_browser_routes(self):
        b = await self.joined()
        n = b.name
        status, body = await browser("GET", "/gate/status")
        self.assertEqual(body["protocol"], 2)
        self.assertIn(n, [x["name"] for x in body["boxes"]])
        status, body = await browser("POST", "/grant", body=b"{}")
        self.assertEqual(body["code"], "box_required")
        status, body = await browser("POST", f"/grant?box={n}", body=b'{"purpose": "x"}')
        self.assertEqual((status, body["path"], body["key"]), (200, "/grant", LOCAL_KEY))
        status, body = await browser("GET", f"/grant/r.{n}.abc123?wait=1")
        self.assertEqual(body["path"], "/grant/abc123?wait=1".replace("abc123", f"r.{n}.abc123"))
        status, body = await browser("GET", "/tabs", bearer=f"g.{n}.tok")
        self.assertEqual((body["path"], body["auth"]), ("/tabs", f"Bearer g.{n}.tok"))
        status, body = await browser("GET", "/tabs")
        self.assertEqual((status, body["code"]), (401, "grant_required"))

    async def test_browser_refuses_a_box_without_chrome(self):
        b = await self.joined(chrome=False)
        status, body = await browser("POST", f"/grant?box={b.name}", body=b"{}")
        self.assertEqual(status, 404)
        self.assertIn("Chrome isn't enabled", body["message"])


class Lifetimes(unittest.TestCase):
    def test_parse(self):
        p = relay_link.parse_lifetime
        self.assertEqual(p("close"), "close")
        self.assertEqual(p("forever"), "forever")
        self.assertEqual(p("12h"), "for:43200")
        self.assertEqual(p("idle:2h"), "idle:7200")
        self.assertEqual(p("for:30m"), "for:1800")
        with self.assertRaises(ValueError):
            p("10s")
        with self.assertRaises(ValueError):
            p("soon")


if __name__ == "__main__":
    unittest.main(verbosity=2)
