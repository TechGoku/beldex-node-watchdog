# Beldex Node Watchdog

A small service that watches a Beldex daemon (`beldexd`), tells you when something is wrong, and can restart the daemon when it hangs.

> **Unofficial.** This is an independent project, not an official Beldex release, and the Beldex team has not reviewed or endorsed it.

It exists because of a real failure reported as [Beldex-Coin/beldex#247](https://github.com/Beldex-Coin/beldex/issues/247): `beldexd` sometimes freezes completely. Its RPC stops answering and it writes nothing to the log, but the process stays alive, so systemd still shows it as `active (running)` and never restarts it. A master node in that state stops sending uptime proofs and is dropped by the network about two hours later.

What the watchdog does about it:

- **Detects the hang**: RPC silent, process alive. It tells this apart from a stopped daemon and from a daemon that is only starting up.
- **Saves evidence first**: thread states (sampled twice), process details and recent log lines, so the freeze can be diagnosed later.
- **Restarts the daemon**, if you allow it, with limits so it can never restart in a loop.
- **Alerts you** on Telegram, Discord or any webhook: when a problem starts, when it gets worse, and when it is over.
- **Watches the rest of a master node**: decommission and deregistration, uptime proof age, storage server and belnet pings, stuck sync, peers, disk space.
- **Shows a status page**, read-only and reachable only from the machine itself.

It is written in Python using only the standard library. There is nothing to `pip install`, on purpose: fewer moving parts on a machine that holds a stake.

> **Tested and not tested.** The logic is covered by 178 automated tests. The full cycle of hang, evidence capture, restart and recovery was run two ways: against a simulated daemon, and against real systemd, where a service that ignores SIGTERM was restarted through `systemctl` and the watchdog itself ran as a `Type=notify` service under the system-call filters of the shipped unit file. Those systemd runs used a user session, so the parts that need root (the dedicated user, the polkit rule, the read-only file system settings) are still only syntax-checked. The RPC parsing was checked against live public Beldex nodes. It has **not** watched a real `beldexd` on a real master node, and Telegram and Discord delivery was tested against local stand-in servers, not the real services. Start with `auto_restart = no` (the default) and watch what it reports before you let it act.

## Try it in one minute

No Beldex daemon is needed. This starts a pretend node on your machine, hangs it, and lets the watchdog deal with it:

```bash
python3 -m beldex_watchdog demo
```

Open the address it prints (http://127.0.0.1:8787/) to watch the status page change. The alerts that would go to Telegram are printed in the terminal. Everything is sped up: a real watchdog waits 3 minutes before calling a daemon hung; the demo waits 8 seconds.

## Use it on a node

```bash
# 1. Create a config (asks a few questions; tokens are typed hidden)
python3 -m beldex_watchdog --config ~/beldex-watchdog.ini init

# 2. Look at the node right now
python3 -m beldex_watchdog --config ~/beldex-watchdog.ini check

# 3. Make sure alerts reach you
python3 -m beldex_watchdog --config ~/beldex-watchdog.ini test-alert

# 4. Start watching (runs in the foreground; Ctrl+C stops it)
python3 -m beldex_watchdog --config ~/beldex-watchdog.ini run
```

`config.example.ini` documents every setting. To keep the watchdog running across reboots, see [Install as a service](#install-as-a-service).

Requirements: Linux, Python 3.9 or newer. Use the daemon's local, unrestricted RPC port (default `http://127.0.0.1:19091`): peer counts, disk space and service pings are only reported there.

## When it restarts the daemon

A restart is the only thing this tool does that can hurt, so every one of these must be true:

1. The RPC gave **no answer at all** (timeout or connection refused) on several probes in a row, for at least `wedge_after` (3 minutes). An error reply does not count: a daemon that answers is not frozen.
2. The daemon **process is confirmed running**. Not running is a stop or a crash, which is reported but handled differently.
3. The process is **older than `startup_grace`** (10 minutes). A starting daemon is slow, not hung.
4. The RPC **has answered at least once before**. A wrong `rpc_url` looks exactly like a hang; without one earlier answer there is no proof the address is right, so nothing is restarted.
5. **Fewer than `max_restarts` (3) restarts** happened within `restart_window` (6 hours). After that it only alerts. The count is kept on disk, so restarting the watchdog does not reset it.
6. **`auto_restart = yes`** for that node, and the node is not paused.

If any of these fails, you get an alert that says which one, and what to run by hand.

What it will not do unless you turn it on:

- Start a daemon that is stopped (`restart_when_down`). You may have stopped it on purpose.
- Restart on a stuck sync (`restart_on_stall`). This also needs a reference node, to prove the network itself is still moving.

Planned work on the node? Pause first:

```bash
beldex-watchdog pause 30m        # no alerts, no restarts, for 30 minutes
beldex-watchdog resume
```

## What it checks

| Check | Warning | Critical |
|---|---|---|
| RPC | – | silent for 3 min with the process alive (hung), or error replies for 3 min |
| Process | – | not running for 2 min |
| Sync | no new block for 5 min, or catching up for 15 min | no new block for 15 min |
| Peers | no outgoing connections | no connections at all for 5 min |
| Master node | not registered | decommissioned (with the network's reason and time left); deregistered |
| Uptime proof | older than 75 min | older than 105 min (the network drops the node at 2 h 5 min) |
| Storage server, Belnet | no ping to the daemon for 5 min | for 30 min (no pings means no uptime proofs) |
| Seen by the network (optional) | a reference node's last proof from you is older than 75 min | older than 105 min |
| Disk space | below 10 GiB | below 3 GiB |

All limits are settings. Uptime proof limits follow the network type (mainnet, testnet, devnet) automatically.

## Alerts

```
🔴 mn-fra-1 / main — Not responding (hung)
The daemon has not answered its RPC for 3m although its process is still running
(pid 1234, up 16d 21h). This is the known hang where beldexd freezes without logging
anything. Last answer: 2026-12-07 05:10:53 UTC, height 6,053,064.
→ Auto-restart is on: restarting it now (restart 1 of 3 allowed per 6h).

🔵 mn-fra-1 / main — Restarted the node (the daemon is hung)
The restart command finished in 1m 36s. Waiting for the daemon to come back (restart 1 of 3).
Evidence saved on the node: /var/lib/beldex-watchdog/diagnostics/main-20261207T051402Z

✅ mn-fra-1 / main — RPC: back to normal
Answered in 12 ms (height 6,053,071). The problem lasted 5m 40s.
```

A problem is announced once, again if it becomes critical, as a reminder every 6 hours while it stays critical, and once when it is resolved. A rate limit stops a flapping node from flooding you.

- **Telegram**: create a bot with @BotFather, start a chat with it, put the token and chat id in `[telegram]`.
- **Discord**: Server settings → Integrations → Webhooks → New webhook, put the URL in `[discord]`.
- **Anything else**: `[webhook]` POSTs the alert as JSON. With `secret` set, each request is signed; verify it like this:

  ```python
  expected = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
  ok = hmac.compare_digest("sha256=" + expected, request.headers["X-Watchdog-Signature"])
  ```

- **If the whole machine dies** no on-host tool can tell you. Set `[heartbeat] url` to a check on a service such as healthchecks.io or Uptime Kuma: the watchdog pings it while it runs, and that service alerts you when the pings stop.

## Status page

Enabled by default at http://127.0.0.1:8787/. It listens on the machine itself only and the config loader refuses any other address. To see it from your own computer:

```bash
ssh -L 8787:127.0.0.1:8787 your-node
```

then open http://127.0.0.1:8787/. The same information is available in the terminal with `beldex-watchdog status`.

## Commands

| Command | What it does |
|---|---|
| `run` | Run the watchdog in the foreground. |
| `check` | Check every node once and print the result. Exit code 0 healthy, 1 warning, 2 critical, so it also works from cron or another monitoring tool. `--json` for machines. |
| `status` | Show what the running watchdog currently sees, with recent events. |
| `test-alert` | Send a test message to every alert channel. |
| `pause [node] 30m`, `resume` | Silence alerts and restarts during maintenance. |
| `init` | Create a configuration file. `--defaults` writes the commented template without asking. |
| `demo` | The simulated hang described above. |

`--config PATH` works before or after the command. Without it, `$BELDEX_WATCHDOG_CONFIG` or `/etc/beldex-watchdog/config.ini` is used.

Several daemons on one machine: add one `[node:NAME]` section per daemon, each with its own `rpc_url` and `unit`. A daemon that runs as a user service (`systemctl --user`) also needs `systemd_scope = user` in its section.

## Evidence bundles

Before restarting a hung daemon the watchdog writes a folder under `<state_dir>/diagnostics/`:

- `threads.tsv`: every thread's name, state, CPU time, context switches, wait channel and current system call
- `summary.json`: which threads did any work between two samples taken 3 seconds apart, plus when the daemon last answered
- `proc_*.txt`, `system_*.txt`: the kernel's view of the process, memory and I/O pressure
- `journal_tail.txt`: the daemon's last log lines (needs the `systemd-journal` group)
- `gdb_backtraces.txt`: stack traces of every thread, only with `capture_gdb = yes` (needs gdb and root)

This is the information the hang report asks for. Bundles stay on the node, are readable only by the watchdog's user, and are never attached to an alert, because log lines can contain addresses. The 10 newest are kept. The daemon's environment is never captured.

## Security

- **No dependencies.** Standard library only; nothing to install, nothing to update except Python itself.
- **Least privilege.** The service runs as its own user. With the polkit rule it can restart the listed Beldex units and do nothing else. The systemd unit adds a sandbox (read-only system, no capabilities, restricted system calls).
- **The config is treated as sensitive.** The watchdog refuses to start if other users can write to the config (it sets the restart command) or can read it while it holds tokens. Secrets can also live in separate files (`bot_token_file`).
- **Secrets stay out of logs.** URLs carrying a token are never logged, errors are built from status codes, and a log filter scrubs known secrets from messages and tracebacks.
- **Commands run without a shell**, from an argument list, with a fixed search path and a minimal environment. Unit names are validated and passed after `--`.
- **Replies are untrusted.** RPC replies are size-capped, type-checked and stripped of control characters before any of their text reaches a log, a terminal or an alert. Discord mentions are disabled.
- **Alerts go out over HTTPS only**, certificates verified, redirects not followed, proxy settings from the environment ignored.
- **The status page is read-only and local.** GET and HEAD only, loopback only, Host header checked (blocks DNS rebinding), fixed URL table (no path traversal), strict Content-Security-Policy, no third-party resources, no inline script.
- **State files** are written atomically with mode 0600 in a 0700 directory.

Things it deliberately does not protect against: someone who is already root on the node, or who already controls the watchdog's user.

## Install as a service

These steps need root and have not been run as written on a live node; they were assembled from the systemd and polkit documentation. What was tested is described at the top of this page. Read the steps before you paste them.

```bash
# Build one runnable file and install it
python3 tools/build_pyz.py
sudo install -D -m 0755 dist/beldex-watchdog.pyz /usr/local/lib/beldex-watchdog/beldex-watchdog.pyz
sudo ln -sf /usr/local/lib/beldex-watchdog/beldex-watchdog.pyz /usr/local/bin/beldex-watchdog

# A user of its own, and a config only root and that user can read
sudo useradd --system --no-create-home --shell /usr/sbin/nologin beldex-watchdog
sudo install -d -m 0750 -o root -g beldex-watchdog /etc/beldex-watchdog
sudo beldex-watchdog --config /etc/beldex-watchdog/config.ini init
sudo chown root:beldex-watchdog /etc/beldex-watchdog/config.ini
sudo chmod 0640 /etc/beldex-watchdog/config.ini

# The service, and the rule that lets it restart the Beldex daemon (and nothing else)
sudo install -m 0644 deploy/beldex-watchdog.service /etc/systemd/system/
sudo install -m 0644 deploy/50-beldex-watchdog.rules /etc/polkit-1/rules.d/
sudo systemctl daemon-reload
sudo systemctl enable --now beldex-watchdog
journalctl -u beldex-watchdog -f
```

Edit the unit list in `50-beldex-watchdog.rules` if your daemon's service is not called `beldex-node.service`.

The polkit rule needs polkit 0.106 or newer (Debian 12+, Ubuntu 24.04+). On older systems, such as Ubuntu 22.04, copy `deploy/run-as-root.conf` to `/etc/systemd/system/beldex-watchdog.service.d/` instead. The watchdog then runs as root inside the same sandbox; the file explains the trade-off.

Run `pause`, `resume` and `status` with `sudo`, because the state directory belongs to the service user.

## Development

```bash
python3 -m unittest discover -s tests -t .     # 178 tests, about 80 seconds
python3 tools/build_pyz.py                     # dist/beldex-watchdog.pyz
```

The two tests in `tests/test_systemd.py` start throw-away services in your own systemd user session (`systemd-run --user`). They need no root, clean up after themselves, and are skipped where no user session exists, as in most containers.

```
beldex_watchdog/
  engine.py        the decisions: checks, hang confirmation, restart rules
  rpc.py           JSON-RPC probe and reply validation
  process.py       process state from systemd, a pid file or /proc
  alerts.py        Telegram, Discord, webhook; dedupe, retry, rate limit, redaction
  diagnostics.py   evidence capture
  app.py           the service: threads, heartbeat, systemd notifications
  statuspage.py    the local read-only page (web/ holds its files)
  config.py        strict config loading; template.py is the commented template
  sim.py           the pretend daemon used by the demo and the tests
tests/             one file per area; test_engine.py is the one to read first,
                   test_systemd.py runs against a real systemd user session
deploy/            systemd unit, polkit rule, root fallback
```

## Notes

- `beldexd` itself contains systemd keep-alive code (`sd_notify("WATCHDOG=1")`, compiled in when the build has systemd support). If your build has it, `WatchdogSec=` in the daemon's own unit may be a second safeguard against the same hang. This is read from the source, not tested.
- Licensed under the MIT License; see `LICENSE`.
