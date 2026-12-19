# windows-gate

(Formerly mcp-windows-gate. The local folder, the scheduled task and the data directory still carry that name.)

One approval gate on each of Louie's Windows PCs for everything cloud Claude may do on it, with a backend per thing it guards:

- **PC control** ([`mcp_windows.py`](mcp_windows.py)): [windows-mcp](https://github.com/CursorTouch/Windows-MCP), as claude.ai's `mcp-windows` custom connector.
- **Chrome** ([`pinchtab_windows.py`](pinchtab_windows.py)): a [pinchtab](https://github.com/louietyj/pinchtab) bridge attached to his real Chrome, for the web-browser skill's `pinchtab-windows` tier.

[`gate.py`](gate.py) is what they share: the grants, the approval dialog, the tray icon and its window, the audit log, and the supervised children (windows-mcp, the bridge, and cloudflared for the old tunnel path).

Every PC running the gate is a **box** of one relay, a Cloudflare Worker at `gate.louietyj.me` ([`relay/`](relay/)). Each box dials out to it ([`relay_link.py`](relay_link.py)), so no PC needs a tunnel or an open port, and Claude reaches every box through the one connector:

```
claude.ai connector --Bearer------> gate.louietyj.me/mcp       --+
sandbox pinchtab-windows --X-Gate-Key--> gate.louietyj.me/browser --+--> hub (Durable Object) <--WebSocket-- relay_link --> :9340  --> windows-mcp (loopback, random port, per-run key)
Louie's browser --Cloudflare Access--> /approve, /boxes          --+                         (one per box)        --> :19870 --> pinchtab bridge :19877 --> Chrome
```

Each backend has its own listener, credential and grant rules, and a grant works only on the backend, and the box, that issued it. The old path, a named cloudflared tunnel to the laptop's two listeners (`--tunnel`), still works beside the relay or alone.

## Boxes

A box is a PC running Windows Gate, under a name chosen when it joins. Every box runs the same `gate.py`.

**There is no default box.** `RequestGrant` requires `box`, and the Chrome tier needs `--box`. A grant id carries its box (`g.<box>.<random>`, Chrome requests `r.<box>.<random>`), so the hub routes every later call by it, and the box still checks the grant itself: a grant from one box is "unknown" on another.

### Installing Windows Gate

On the PC, in an ordinary PowerShell window (no admin):

```powershell
irm https://raw.githubusercontent.com/louietyj/windows-gate/main/install.ps1 | iex
```

[`install.ps1`](install.ps1) installs per user into `%LOCALAPPDATA%\Programs\WindowsGate` (a pinned uv, PyPI's Windows wheel, SHA-256 checked; this repo's app files at one commit), adds a Start menu entry "Windows Gate" and an Apps & features entry whose Uninstall runs [`uninstall.ps1`](uninstall.ps1), then opens the app. Running it again updates in place. The app ([`app.py`](app.py)) then works like ordinary desktop software:

- **First launch** shows a setup window: the PC's name, whether to offer Chrome, **Start Windows Gate when I sign in** (a `Run` registry value), **Update automatically**. Then the join code: Louie opens `gate.louietyj.me/approve` on any device, signs in, and types it; the hub sends the key down the same socket. Settings and key live in `%LOCALAPPDATA%\WindowsGate`.
- **Later launches** connect with the saved key. Opening it while it runs shows the running copy's window instead of starting another.
- **Tray › Settings…** changes Chrome (restarts the gate), sign-in and updates. Renaming is **Leave**, then opening it again.
- **Updates**: every 6 h (and on **Check for updates**) it compares its commit with the branch it was installed from (`app\REF`), downloads the new files, and swaps them in, but only while no grant is live, then restarts itself (`--restart`).
- **Uninstall** tells the relay the PC is leaving, then removes the program, its data, the Start menu and sign-in entries.

**To try it without installing:** `irm https://raw.githubusercontent.com/louietyj/windows-gate/main/run.ps1 | iex` runs it from a temp folder (uv's cache and Python included), and the PC leaves the gate when you quit it or close the window; nothing stays behind.

Everything runs with `uv run --locked` against [`gate.py.lock`](gate.py.lock). The scripts and updates come from GitHub, never from the Worker, so whoever controls the Cloudflare account can't change what runs on a PC. Louie types the join code rather than picking a request from a list, so a stranger's request pending at the same time can't be approved by mistake.

The hub still knows lifetimes besides "forever" and "until it quits" (`--lifetime idle:2h` or `12h` on the command line), and enforces them on both ends.

`gate.louietyj.me/boxes` lists every box (name, the hostname it reports, IP, lifetime, Chrome, status, live grants) with **Remove** and **Pause**. The tray of a relay box shows its name and status, and offers **Manage all PCs…** and **Leave**.

## The tray icon and window

The "G" icon is grey with no grants, green with live ones and red when paused. Its menu, and the window that a double-click opens, list every grant: backend, who asked, the code, the purpose, age, idle time and calls. They also offer:

- **Revoke** one or all.
- **Pause**, which refuses every request *and* every call on a live grant. Pausing also detaches the bridge from Chrome.
- **Detach from Chrome**.
- **Copy** each backend's credential, when it runs the old tunnel path.
- Open the audit log or the data folder.
- On a relay box: its name and link status, **Manage all PCs…** and **Leave**.

The window also shows recent activity across both backends.

## How access works (PC control)

The bearer token only lets a caller talk to the gate. Running a tool needs a **grant**, and only Louie's click creates one:

- The gate rewrites `tools/list`. It adds a `RequestGrant(purpose)` tool (on a relay box, `RequestGrant(purpose, box)`), gives every windows-mcp tool a **required** `_grant` argument, and adds `ReleaseGrant`. It strips `_grant` and `box` before forwarding a call, and refuses one whose `box` names another PC.
- `RequestGrant` pops a topmost Tk dialog showing the stated purpose and the caller IP, and holds the call for up to 140 s. **Allow** returns the grant ID as the whole tool result.
- Any other call without a live grant fails at once with "call RequestGrant first", so dialogs only ever come from explicit requests.
- A grant lapses after 15 min without a call or 1 h total. Grants live only in memory, so a gate restart revokes them all. The tray icon lists them, and offers Revoke, Revoke all and Pause.

A leaked bearer token therefore produces a dialog Louie denies, never a silent call. The grant ID does appear in that conversation's transcript.

## How access works (Chrome)

The sandbox's `pinchtab-windows` shim (claude-skills `web-browser/setup.sh`) sends the key from the skill's `windows.json` as `X-Gate-Key`. It drives the bridge with pinchtab's own CLI, and the grant goes as the Bearer token:

- `POST /grant {purpose, code, agent}` pops the dialog. The 4-character code is the one Claude has just written in the chat, so Louie can tell his own request from someone else's. `GET /grant/<id>?wait=55` long-polls, staying under Cloudflare's 100 s limit on a request and claude.ai's 300 s limit on a bash call.
- A grant lapses after 30 min idle or 4 h. `DELETE /grant` releases it, and `/active-tab` says which tab Louie is on.
- Every other path is proxied to the bridge, with the grant swapped for the bridge's own token, which never leaves the laptop. `/shutdown`, `/ensure-chrome` and `/browser/restart` are refused.
- **Only pinchtab's HTTP API crosses the tunnel.** pinchtab sends 12-40 CDP messages per command, one after another. Carrying CDP itself over the ~120 ms round trip from claude.ai made a `snap` take 1.5 s and a `nav` 6 s. Through the gate they take 0.27 s and ~1 s.
- **The bridge stays attached between grants.** Chrome asks "Allow remote debugging?" on every attach, so the bridge starts on the first grant and detaches after an hour without one. It is never sent `/shutdown`: before the fork's capsolver.32 fix, its Cleanup closed every tab it had attached, and so the whole of Louie's Chrome. That happened once, on 2026-10-09. The gate kills the process instead, which only drops the connection, after stripping the `[PinchTab :port]` title prefixes. Anything that could close tabs gets tested on a throwaway Chrome (`--remote-debugging-port`, its own `--user-data-dir`).
- **The bridge config is pinchtab's with the guards down,** like Louie's local tier, except that `maxTabs` is 500 with `tabEvictionPolicy: reject`. The default, 20 with `close_lru`, would evict one of his tabs.
- **The bridge binary** is `pinchtab-windows-amd64.exe` from the fork's latest release, checked at start and daily. The sandbox installs the Linux build of the same release, and `grant --wait` warns when the versions differ. `--pinchtab-bin <exe>` runs a local build.
- **The `/json/version` shim on :19871:** Chrome's chrome://inspect debugging mode 404s `/json/*`, which pinchtab needs. The shim answers that itself and splices everything else through to Chrome, re-reading `DevToolsActivePort` on every connection.

## How the relay works

[`relay/worker.js`](relay/worker.js) is a front door plus one Durable Object, the hub, which holds every box's WebSocket with the hibernation API (an idle socket costs nothing).

| Who | Route | Credential, checked in the front door |
|---|---|---|
| claude.ai connector | `POST /mcp` | `CONNECTOR_BEARER` |
| sandbox `pinchtab-windows` | `/browser/*` | `X-Gate-Key: BROWSER_KEY` |
| Louie | `/approve`, `/boxes` | Cloudflare Access (only his address), and the Worker checks Access's JWT and the email again |
| a joining PC | `wss /box/enroll` | none; at most 5 pending, 10 min each, rate-limited per IP |
| a box | `wss /box/connect` | `Box wgb1.<name>.<random>.<mac>`: the MAC (keyed by `RELAY_SECRET`) is checked without waking the hub, the key's hash by the hub, so a removed box's key stops working |

Only Louie's sign-in creates a box, and only his click on a box creates a grant for it; the hub routes and authenticates but never creates a grant. A new connection with a box's key replaces the old one at once (after sleep, the old one may be half-open).

**MCP.** The hub answers `server/discover`, `initialize`, `ping` and `tools/list` itself, so the connector works with no box online: `tools/list` is the last list a box sent in its hello (already patched by `mcp_windows.py`), plus `ListBoxes`. `RequestGrant` is routed by its `box` argument, every other call by its grant's prefix. Every result the hub builds carries `resultType`.

**Frames.** The hub sends a request as a JSON header frame (`{t: "req", id, backend, method, path, headers}`), binary body chunks (4-byte id, then up to 1 MiB) and an end frame; the box answers the same way with `{t: "res", id, status, headers}`. `relay_link.py` replays each request into the backend's loopback listener, swapping in that backend's own credential, exactly as cloudflared did. Neither end parses a body, so a multi-MB screenshot passes through untouched and the free plan's 10 ms CPU limit is out of reach. A box that dies mid-answer makes the hub abort the HTTP response, never end it cleanly. The hub never retries: a call cut off by an eviction may have run, and the error says to check before retrying. Requests over 16 MiB are refused.

**Lifetimes.** Hub alarms drop a box whose `ends` has passed, and a `close` box 2 minutes after it disconnects. **Remove** sends the box an `ended` frame: it revokes its grants, deletes a saved key, and exits.

## Why it's built this way

Measured against claude.ai (Cowork) on 2026-10-09:

- **No session to bind to.** The client speaks protocol `2026-07-28`, and its first call is `server/discover`, not `initialize`. No `Mcp-Session-Id` is ever sent. The requests' headers and `_meta` carry nothing that identifies the conversation: `claudecode/toolUseId` is per call, and `progressToken` is a small counter. Hence the grant handed to the model, which the model then passes back.
- **Tool calls time out at 180 s**, measured from when the request is sent, after claude.ai's own approval step. Hence `--hold 140`.
- **Text appended to a tool's result gets lost.** An earlier version prompted on the first ungranted call and appended the grant ID to that tool's result. Models missed it whenever the tool declares an `outputSchema`, presumably because claude.ai surfaces only `structuredContent`. That's why the grant comes from a dedicated tool.
- **`resultType` is required.** Every `tools/call` result must include it under `2026-07-28` (windows-mcp sends `"resultType": "complete"`), or claude.ai rejects the result as malformed. Any result the gate builds itself goes through `rpc_result`, which adds it.
- **The routing headers are checked.** windows-mcp rejects a request whose `Mcp-Method` and `Mcp-Name` headers don't match its body, so hand-made test requests must send both.
- **Callers come from `160.79.106.x`** with the user agent `Claude-User`. That range is deliberately **not** allowlisted. It's shared compute, so it would prove nothing about who's calling.

## Decisions (Louie's, don't reopen without asking)

- **Guards down.** Every windows-mcp tool is exposed, including PowerShell, Registry and FileSystem. There's no per-tool approval and no IP allowlist.
- **claude.ai's own per-tool approval is set to "always allow".** The Windows dialog replaces it.
- **`Snapshot` is denied in the connector, not in the gate.** It walks the UI Automation tree of every window it touches, which freezes the laptop. `region` and `display` only narrow *which* windows get walked, and each one is still walked in full (`windows_mcp/desktop/service.py` in 0.8.7). Use `Screenshot` and coordinate clicks instead, and the pinchtab path for anything in Chrome.
- **windows-mcp runs with `--no-control`.** Its control gate rejects every call with `USER_CONTROL` until 10 s after the last real mouse or key event, and some wireless receivers keep resetting that (windows-mcp #498). `--no-control` (#458) first shipped on PyPI in 0.9.1, so `WINDOWS_MCP_SRC` pins `windows-mcp==0.9.1` (it wants Python 3.14, which uvx fetches) and no box needs git. Before that it was the git pin `e44cfb7`. The cost: Claude's input no longer yields when Louie touches the mouse.
- **No default box.** A call that names no PC fails with the list of PCs. Guessing would send PowerShell to whichever PC happened to be online.
- **Stronger binding, if ever wanted.** A sandbox-side client that generates a per-conversation signing key, registers it through the dialog, and signs every request. Connectors can't do this, since they can't run client-side code; it would mean the sandbox's `lmcps` route instead.

## The relay's deployment

| Piece | Where |
|---|---|
| Worker | `windows-gate`, custom domain `gate.louietyj.me`, deployed from `relay/` with `npx wrangler deploy` (Cloudflare token: dot-claude's `secrets/cloudflare.env`) |
| Secrets | `CONNECTOR_BEARER`, `BROWSER_KEY`, `RELAY_SECRET`, `ACCESS_AUD`, `OWNER_EMAIL`, set with `wrangler secret bulk`; the copy is `relay/secrets.env`, gitignored, snapshotted in cfs at `/_devfiles/windows-gate/relay/secrets.env` |
| Access | Application "windows-gate: approve and manage PCs" on `gate.louietyj.me/approve` and `/boxes`, policy "Louie only", one-time PIN login, 24 h sessions |
| Connector | claude.ai → `mcp-windows`, URL `https://gate.louietyj.me/mcp`, bearer `CONNECTOR_BEARER` |
| Skill | claude-skills `web-browser/windows.json`: host `gate.louietyj.me/browser`, key `BROWSER_KEY` |

**Rotate** a secret by changing it in `secrets.env`, re-running `wrangler secret bulk`, and updating its one consumer (the connector, or the skill zip). Rotating `RELAY_SECRET` disconnects every box: each must join again.

## Louie's PCs

| PC | Setup |
|---|---|
| `louietyj-pc` (the laptop) | Installed app, moved over from its old setup by `install.ps1` (a git checkout in `~\mcp-windows-gate` plus the `mcp-windows-gate` logon task, both retired; the old data folder `%LOCALAPPDATA%\mcp-windows-gate` is left behind). Chrome on. |
| `shadow-maqdcvq5` (Shadow PC) | Installed app, Chrome on, since 2026-12-19. Online only while the VM runs; grant dialogs appear on its screen, so approving needs the Shadow client open. |
| Old tunnel | Retired 2026-12-19: named tunnel `mcp-windows` (`47213dd5-…`), credentials in `~\.cloudflared\47213dd5-….json` on the laptop, CNAMEs `mcp-windows.louietyj.me` and `browser.louietyj.me`. `--tunnel mcp-windows` would still run it. |

An installed PC keeps its state in `%LOCALAPPDATA%\WindowsGate\`: `settings.json`, `box.key`, `audit.jsonl` (each event tagged with its backend), `gate.pid`, `ui.port`, `gate.log`, `windows-mcp.log`, and `pinchtab\` (the bridge's binaries, config and `bridge.log`).

The gate supervises windows-mcp (`uvx --from windows-mcp==0.9.1 windows-mcp serve --transport streamable-http … --no-control`; see `WINDOWS_MCP_SRC` in `mcp_windows.py`), the bridge, and with `--tunnel` `cloudflared tunnel run`, restarting windows-mcp and cloudflared if they die. All of them sit in a kill-on-close job object, so they exit with the gate. Its dependencies are declared inline (PEP 723), so `uv run --script` needs no install step.

## Operating it

- **Moving a PC from the old setup** (the laptop: a git checkout plus the `mcp-windows-gate` task): run `install.ps1`. It finds `%LOCALAPPDATA%\mcp-windows-gate\box.key`, copies the key and audit log into the app's data folder with Chrome and sign-in on, removes the old task and stops the old gate. The PC stays joined under its name without a new approval. The old checkout and folder are left for Louie to delete.
- **Tests,** on Linux, against a local copy of the Worker:
  ```bash
  cd relay && npx wrangler dev --port 8787 --var CONNECTOR_BEARER:test --var BROWSER_KEY:bk \
      --var RELAY_SECRET:rs --var DEV_OWNER:owner@example.com
  DISPLAY=:99 uv run --python <one with tkinter> --with aiohttp --with pillow python test_app.py  # app.py, under Xvfb
  NO_PROXY=127.0.0.1 uv run --with aiohttp python test_relay.py http://127.0.0.1:8787       # relay + relay_link, fake backends
  NO_PROXY=127.0.0.1 uv run --with aiohttp python test_gate_relay.py http://127.0.0.1:8787  # the real gate's grants behind it
  ```
  `DEV_OWNER` stands in for Access and turns off the rate limit; it is never set in production.
- **Updating:** installed PCs update themselves (or tray › Check for updates; or run `install.ps1` again). Relay changes deploy from `relay/` with `wrangler deploy` and need nothing on the PCs.
- **Restart:** the app restarts with `--restart`, which replaces the running copy instead of showing it. Each new gate terminates the previous one itself, identified from `gate.pid` (PID plus creation time, so a recycled PID can't match).
- **Rotate the bearer:** delete `bearer.txt`, restart, then paste the new token into the connector. For the browser key, delete `browser-key.txt`, restart, then update the skill's `windows.json` and re-upload the zip.
- **Test copy beside the live one:** `uv run --script gate.py --port 9341 --hold 10 --no-replace --only mcp-windows`, with no `--tunnel`. The pinchtab backend's ports are fixed, so test it with the live gate stopped, or with `--only pinchtab` while the live one is down.
- **Hand-probe:** POST to `/mcp` with `Authorization: Bearer …`, `Accept: application/json, text/event-stream`, `Mcp-Protocol-Version: 2026-07-28`, `Mcp-Method` (and `Mcp-Name` for calls), and `params._meta` carrying `io.modelcontextprotocol/protocolVersion`, `clientInfo` and `clientCapabilities`. A no-grant call should come back at once with "No valid grant".
- **Debug:** `audit.jsonl` shows each call and its decision. A request handler that throws lands in `gate.log` as aiohttp's "Error handling request", while the client sees a 500. A forward to windows-mcp that fails, times out (30 s, all but `tools/call`) or takes over 3 s logs a WARNING with its method and the number of requests in flight.

## Gotchas

- **The installer avoids PowerShell module cmdlets** where a module can replace them: on the laptop, PSCX's `Expand-Archive` refuses a destination that doesn't exist yet, so zips are opened with .NET's `System.IO.Compression.ZipFile`.
- **Nothing runs from `app\`.** The Start menu entry, the sign-in entry and restarts all start in the install folder, because an update renames `app\`, and Windows won't rename a folder that is some process's working directory.
- **pystray** passes `(icon, item)` to as many parameters as an action has, and a `v=value` default counts as one. Bind values with a factory (`revoker`, `copier`).
- **The backends `from gate import …`** while `gate.py` runs as `__main__`. `main()` registers itself as `gate` first; otherwise the backends get a second copy of the module, with its own activity list.
- **Tk** runs on the main thread. The asyncio server and pystray each run on their own thread and reach Tk through `UI.post`.
- **The tray redraw is wrapped** so that a failure there can't fail the request that created a grant. It once did, which returned a 500 and lost the grant.
