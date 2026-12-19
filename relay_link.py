"""The box's link to the relay (relay/worker.js), in cloudflared's place: it dials out,
joins once with a code Louie approves, then replays each relayed request into the
backend's loopback listener and streams the answer back.

    {"t": "req", "id", "backend", "method", "path", "headers"}   then body chunks, then {"t": "end", "id"}
    {"t": "res", "id", "status", "headers"}                      then body chunks, then {"t": "end", "id"}

A body chunk is a binary frame: a 4-byte big-endian id, then up to 1 MiB.
Imports nothing from the gate, so it runs (and is tested) on Linux too.
"""
import asyncio
import ctypes
import json
import logging
import os
import pathlib
import re
import struct
import sys
import time
import urllib.parse

import aiohttp

log = logging.getLogger("gate.relay")
CHUNK = 1024 * 1024
MAX_MSG = 40 * 1024 * 1024
HEARTBEAT = 30
HOP = {"host", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade"}
MCP_META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {"name": "windows-gate-relay", "version": "1"},
    "io.modelcontextprotocol/clientCapabilities": {},
}


class Ended(Exception):
    """The box leaves the gate for good: denied, removed, lifetime over, window closed."""


class Local:
    """One backend's loopback listener, and the credential it checks."""

    def __init__(self, port, header, value):
        self.port, self.header, self.value = port, header, value


def parse_lifetime(text):
    """'close', 'forever', 'idle:2h', '12h', 'for:30m' -> the hub's 'close' | 'forever' | 'idle:<s>' | 'for:<s>'."""
    text = (text or "close").strip().lower()
    if text in ("close", "forever"):
        return text
    m = re.fullmatch(r"(?:(idle|for):)?(\d+)\s*([smhd]?)", text)
    if not m:
        raise ValueError(f"bad lifetime {text!r}: use close, forever, idle:2h or 12h")
    secs = int(m.group(2)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(3)]
    if not 60 <= secs <= 30 * 86400:
        raise ValueError("a lifetime must be between 1 minute and 30 days")
    return f"{m.group(1) or 'for'}:{secs}"


def span(secs):
    return f"{secs // 3600} h" if secs % 3600 == 0 else f"{secs // 60} min"


def describe_lifetime(lt):
    if lt == "close":
        return "until this window closes"
    if lt == "forever":
        return "forever (starts at logon)"
    kind, secs = lt.split(":")
    return f"until {span(int(secs))} idle" if kind == "idle" else f"for {span(int(secs))}"


def pid_alive(pid):
    if sys.platform == "win32":
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        h = k32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if not h:
            return False
        try:
            return k32.WaitForSingleObject(ctypes.c_void_p(h), 0) == 0x102  # WAIT_TIMEOUT: still running
        finally:
            k32.CloseHandle(ctypes.c_void_p(h))
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def parse_rpc_body(ctype, body):
    """The first JSON-RPC message in a JSON or SSE response body."""
    text = body.decode("utf-8", "replace")
    if ctype.startswith("text/event-stream"):
        for event in re.split(r"\r?\n\r?\n", text):
            data = "\n".join(l[5:].lstrip(" ") for l in event.splitlines() if l.startswith("data:"))
            if data.strip():
                return json.loads(data)
        return None
    return json.loads(text)


async def leave_with_key(url, key):
    """Tell the relay this PC is leaving, without running the gate (the uninstaller)."""
    ws_url = re.sub(r"^http", "ws", url.rstrip("/"))
    async with aiohttp.ClientSession(trust_env=True) as http:
        async with http.ws_connect(f"{ws_url}/box/connect", headers={"Authorization": f"Box {key}"}) as ws:
            await ws.send_str(json.dumps({"t": "leave"}))
            await ws.receive(timeout=5)


class RelayLink:
    def __init__(self, url, box, lifetime, locals_, *, chrome=False, key_file=None, parent_pid=None,
                 hostname="", version="", on_code=None, on_status=None, on_pause=None, state=None):
        self.ws_url = re.sub(r"^http", "ws", url.rstrip("/"))
        self.box, self.lifetime, self.locals = box, lifetime, locals_
        self.chrome, self.key_file, self.parent_pid = chrome, key_file, parent_pid
        self.hostname, self.version = hostname, version
        self.on_code = on_code or (lambda code, url, expires: None)
        self.on_status = on_status or (lambda text: None)
        self.on_pause = on_pause or (lambda paused: None)
        self.state = state or (lambda: {})
        self.key = None
        if key_file and pathlib.Path(key_file).exists():
            self.key = pathlib.Path(key_file).read_text(encoding="ascii").strip() or None
        self.ws = None
        self.send_lock = asyncio.Lock()
        self.started = self.last_request = time.time()
        self.tools = None
        self.loop = None
        self.http = None
        self.status = "starting"

    # --- for the gate, from any thread

    def notify(self):
        """The grants or pause state changed: tell the hub, for its /boxes page."""
        if self.loop:
            self.loop.call_soon_threadsafe(lambda: asyncio.ensure_future(self.send_state()))

    def leave(self):
        """Louie chose Leave: the hub forgets this box, and a saved key is deleted."""
        if self.loop:
            return asyncio.run_coroutine_threadsafe(self._leave(), self.loop)

    # --- lifecycle

    def set_status(self, text):
        self.status = text
        log.info("relay: %s", text)
        try:
            self.on_status(text)
        except Exception:
            log.exception("status callback failed")

    async def run(self):
        """Run until the box leaves the gate; raises Ended with the reason."""
        self.loop = asyncio.get_running_loop()
        # trust_env: a PC behind an HTTPS_PROXY reaches the relay through it. The local
        # backends are on 127.0.0.1, which proxies never handle.
        self.http = aiohttp.ClientSession(auto_decompress=False, trust_env=True,
                                          timeout=aiohttp.ClientTimeout(total=None, sock_connect=10))
        watcher = asyncio.ensure_future(self.watch())
        work = None
        try:
            if not self.key:
                await self.enroll()
            work = asyncio.ensure_future(self.connect_loop())
            done, _ = await asyncio.wait({work, watcher}, return_when=asyncio.FIRST_COMPLETED)
            for t in done:
                t.result()  # re-raises Ended
        finally:
            for t in (watcher, work):
                if t is not None:
                    t.cancel()
            await self.http.close()

    async def enroll(self):
        q = urllib.parse.urlencode({"name": self.box, "hostname": self.hostname, "lifetime": self.lifetime,
                                    "chrome": "1" if self.chrome else "0"})
        self.set_status("asking to join")
        try:
            ws = await self.http.ws_connect(f"{self.ws_url}/box/enroll?{q}", heartbeat=HEARTBEAT)
        except aiohttp.WSServerHandshakeError as e:
            raise Ended(f"the relay refused to start a join (HTTP {e.status}): {e.message}")
        async with ws:
            async for msg in ws:
                if msg.type != aiohttp.WSMsgType.TEXT:
                    continue
                m = json.loads(msg.data)
                if m["t"] == "code":
                    self.set_status(f"waiting for approval, code {m['code']}")
                    self.on_code(m["code"], m["approve_url"], m["expires"])
                elif m["t"] == "key":
                    self.key, self.box = m["key"], m["name"]
                    if self.key_file:
                        path = pathlib.Path(self.key_file)
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_text(self.key, encoding="ascii")
                    self.set_status(f"approved as {self.box}")
                    return
                elif m["t"] == "denied":
                    raise Ended("Louie denied this PC on the approve page")
                elif m["t"] == "expired":
                    raise Ended("it wasn't approved within 10 minutes")
        raise Ended("the relay closed the join request")

    async def connect_loop(self):
        backoff = 1
        while True:
            try:
                ws = await self.http.ws_connect(f"{self.ws_url}/box/connect", heartbeat=HEARTBEAT, max_msg_size=MAX_MSG,
                                                headers={"Authorization": f"Box {self.key}"})
            except aiohttp.WSServerHandshakeError as e:
                if e.status == 403:
                    if self.key_file:
                        pathlib.Path(self.key_file).unlink(missing_ok=True)
                    raise Ended("this PC was removed from the gate: open Windows Gate again to rejoin")
                self.set_status(f"relay answered HTTP {e.status}; retrying in {backoff} s")
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as e:
                self.set_status(f"relay unreachable ({e.__class__.__name__}); retrying in {backoff} s")
            else:
                backoff = 1
                self.ws = ws
                try:
                    await self.session(ws)
                finally:
                    self.ws = None
                if ws.close_code == 4001:
                    raise Ended("Louie removed this PC from the gate")
                if ws.close_code == 4000:
                    raise Ended("another copy of this PC connected and took over")
                self.set_status(f"disconnected; reconnecting in {backoff} s")
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30)

    async def watch(self):
        """End the box when its lifetime says so. The hub enforces the same."""
        while True:
            await asyncio.sleep(2)
            kind, _, secs = self.lifetime.partition(":")
            now = time.time()
            if self.parent_pid and not pid_alive(self.parent_pid):
                await self._leave()
                raise Ended("its window was closed")
            if kind == "idle" and now - self.last_request > int(secs):
                await self._leave()
                raise Ended(f"no calls for {span(int(secs))}")
            if kind == "for" and now - self.started > int(secs):
                await self._leave()
                raise Ended(f"it stayed {span(int(secs))}")

    async def _leave(self):
        if self.ws is not None and not self.ws.closed:
            try:
                await self.send_json(self.ws, {"t": "leave"})
            except Exception:
                pass
        if self.key_file:
            pathlib.Path(self.key_file).unlink(missing_ok=True)

    # --- one connection

    async def send_json(self, ws, obj):
        async with self.send_lock:
            await ws.send_str(json.dumps(obj))

    async def send_bytes(self, ws, data):
        async with self.send_lock:
            await ws.send_bytes(data)

    async def send_hello(self, ws):
        await self.send_json(ws, {"t": "hello", "hostname": self.hostname, "version": self.version,
                                  "backends": sorted(self.locals), "tools": self.tools or []})

    async def send_state(self):
        ws = self.ws
        if ws is None or ws.closed:
            return
        try:
            await self.send_json(ws, {"t": "state", **self.state()})
        except Exception:
            log.exception("could not send state")

    async def session(self, ws):
        await self.send_hello(ws)
        await self.send_state()
        tools_task = asyncio.ensure_future(self.refresh_tools(ws)) if self.tools is None and "mcp" in self.locals else None
        incoming, tasks = {}, {}
        try:
            async for msg in ws:
                if msg.type == aiohttp.WSMsgType.BINARY:
                    (rid,) = struct.unpack_from(">I", msg.data)
                    if rid in incoming:
                        incoming[rid]["body"].append(msg.data[4:])
                    continue
                if msg.type != aiohttp.WSMsgType.TEXT:
                    continue
                m = json.loads(msg.data)
                t = m.get("t")
                if t == "welcome":
                    self.box = m.get("name", self.box)
                    self.set_status(f"connected as {self.box}")
                elif t == "req":
                    incoming[m["id"]] = {**m, "body": []}
                elif t == "end" and m["id"] in incoming:
                    req = incoming.pop(m["id"])
                    task = asyncio.ensure_future(self.serve(ws, req))
                    tasks[req["id"]] = task
                    task.add_done_callback(lambda _t, rid=req["id"]: tasks.pop(rid, None))
                elif t == "cancel":
                    incoming.pop(m["id"], None)
                    if (task := tasks.pop(m["id"], None)) is not None:
                        task.cancel()
                elif t == "pause":
                    self.on_pause(bool(m.get("paused")))
                elif t == "ended":
                    if self.key_file:
                        pathlib.Path(self.key_file).unlink(missing_ok=True)
                    raise Ended(f"the relay ended this PC: {m.get('why', '')}")
        finally:
            for task in list(tasks.values()):
                task.cancel()
            if tools_task:
                tools_task.cancel()

    async def serve(self, ws, req):
        rid = req["id"]
        self.last_request = time.time()
        local = self.locals.get(req["backend"])
        if local is None:
            await self.send_json(ws, {"t": "abort", "id": rid, "error": f"this PC has no {req['backend']} backend"})
            return
        headers = {k: v for k, v in req["headers"].items() if k.lower() not in HOP | {local.header.lower()}}
        headers[local.header] = local.value
        body = b"".join(req["body"]) or None
        started = False
        try:
            async with self.http.request(req["method"], f"http://127.0.0.1:{local.port}{req['path']}", data=body,
                                         headers=headers, allow_redirects=False) as r:
                await self.send_json(ws, {"t": "res", "id": rid, "status": r.status,
                                          "headers": {k: v for k, v in r.headers.items() if k.lower() not in HOP}})
                started = True
                async for chunk in r.content.iter_chunked(CHUNK):
                    await self.send_bytes(ws, struct.pack(">I", rid) + chunk)
                await self.send_json(ws, {"t": "end", "id": rid})
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.warning("relayed %s %s failed%s: %r", req["method"], req["path"], " mid-body" if started else "", e)
            if not ws.closed:
                await self.send_json(ws, {"t": "abort", "id": rid, "error": f"the PC could not answer: {e}"})

    async def refresh_tools(self, ws):
        """The backend's patched tools/list, for the hub's cache. Retries for ~10 min: a
        first run downloads Python 3.14 and windows-mcp before it answers."""
        local = self.locals["mcp"]
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": MCP_META}}
        headers = {local.header: local.value, "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream", "Mcp-Protocol-Version": "2026-07-28",
                   "Mcp-Method": "tools/list"}
        for _ in range(300):
            try:
                async with self.http.post(f"http://127.0.0.1:{local.port}/mcp", json=body, headers=headers,
                                          timeout=aiohttp.ClientTimeout(total=20)) as r:
                    if r.status == 200:
                        msg = parse_rpc_body(r.headers.get("Content-Type", ""), await r.read())
                        tools = ((msg or {}).get("result") or {}).get("tools")
                        if tools:
                            self.tools = tools
                            await self.send_hello(ws)
                            return
            except (aiohttp.ClientError, asyncio.TimeoutError, ValueError):
                pass
            await asyncio.sleep(2)
        log.warning("never got a tools/list from the local backend")
