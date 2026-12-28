"""The commented configuration file written by `beldex-watchdog init`.

One template is the single source for both the generated config and the
`config.example.ini` shipped in the repository (a test keeps them identical).
"""

from __future__ import annotations

from string import Template
from typing import Dict

DEFAULTS: Dict[str, str] = {
    "host_label_line": "; host_label = my-node-1",
    "state_dir": "/var/lib/beldex-watchdog",
    "node_name": "main",
    "rpc_url": "http://127.0.0.1:19091",
    "process_lines": "unit = beldex-node.service",
    "master_node": "auto",
    "auto_restart": "no",
    "telegram_lines": "; bot_token = 123456789:replace-with-your-token\n; chat_id = -1001234567890",
    "discord_lines": "; webhook_url = https://discord.com/api/webhooks/000000000000000000/replace-me",
    "status_enabled": "yes",
    "status_port": "8787",
}

_TEMPLATE = Template("""\
# Beldex node watchdog configuration.
#
# Keep this file private: it can hold alert tokens, and it sets the command the
# watchdog runs. The watchdog refuses to start if other users can write to it,
# or can read it while it contains secrets.   chmod 600 <this file>
#
# Durations accept s, m, h, d (30s, 5m, 2h). Sizes accept K, M, G (10G).
# Lines starting with ; or # are comments. Check your edits with:
#     beldex-watchdog check

[watchdog]
# Name shown in alerts and on the status page. Default: this machine's host name.
$host_label_line
# How often each node is checked.
interval = 30s
# Where the watchdog keeps its state and the evidence it captures.
state_dir = $state_dir
log_level = info

# One [node:NAME] section per daemon. Add more sections for more instances,
# for example [node:02] with its own rpc_url and unit.
[node:$node_name]
# The daemon's own RPC address. Use the local, unrestricted ("admin") port so
# peer counts, disk space and service pings are available.
rpc_url = $rpc_url
# How to find the daemon process. Use ONE of:
#   unit = beldex-node.service     the systemd service name (recommended)
#   pid_file = /run/beldexd.pid    a pid file, if you do not use systemd
#   process_name = beldexd         the process name, for a single manual instance
$process_lines
# Who owns that service: "system" (the usual case, systemctl) or "user" (a
# service in your own login session, systemctl --user).
systemd_scope = system
# Is this a master node?  auto = ask the daemon,  yes / no = say so.
master_node = $master_node
# Restart the daemon when it hangs (process alive, RPC silent)?
#   no  = alert only (safe default)       yes = alert, save evidence, then restart
auto_restart = $auto_restart
# Also start the daemon when it is stopped? Leave off if you stop it for maintenance.
restart_when_down = no
# Also restart when the chain stops advancing while the network moves on?
# Needs [reference] rpc_urls below.
restart_on_stall = no
# The restart command. Default: systemctl --no-ask-password restart -- <unit>
# If the watchdog runs as an unprivileged user with a sudoers rule:
; restart_command = sudo -n /usr/bin/systemctl --no-ask-password restart -- beldex-node.service
# Where the blockchain lives; used for the disk check when the RPC is silent.
; data_dir = /var/lib/beldex

[thresholds]
# How long one RPC call may take.
rpc_timeout = 15s
# The daemon is treated as hung after this much unbroken silence ...
wedge_after = 3m
# ... over at least this many probes in a row.
wedge_min_failures = 4
# A daemon younger than this is "starting", not hung. Also the minimum gap
# between two restart attempts.
startup_grace = 10m
# Alert when the process has been gone this long.
down_after = 2m
# No new block for this long: warning, then critical.
stall_warn_after = 5m
stall_crit_after = 15m
# This many blocks behind the network counts as "catching up".
lag_warn_blocks = 10
# Age of the last uptime proof. auto = 75m / 105m on mainnet (proofs are sent
# hourly and expire after 2h 5m).
proof_warn_after = auto
proof_crit_after = auto
# Silence of the storage server or belnet towards the daemon.
service_ping_warn_after = 5m
service_ping_crit_after = 30m
# Free disk space where the blockchain is stored.
disk_warn_below = 10G
disk_crit_below = 3G
# At most this many restarts ...
max_restarts = 3
# ... within this period. After that the watchdog only alerts.
restart_window = 6h
# How long the restart command may run. A hung daemon ignores SIGTERM, so
# systemd waits 90s before it kills it: keep this well above that.
restart_timeout = 4m

[alerts]
# warning = send warnings and critical problems;  critical = critical only.
min_severity = warning
# Repeat an unresolved critical alert this often. 0 = never repeat.
reminder_interval = 6h
# Flood protection.
max_per_hour = 30
# Say hello when the watchdog starts (also tells you the machine rebooted).
notify_on_start = yes
# Healthy checks in a row before a problem is reported as resolved.
recover_after = 2

# Telegram: create a bot with @BotFather, start a chat with it (or add it to a
# group), then put its token and the chat id here.
# A token can also be read from a file:  bot_token_file = /etc/beldex-watchdog/telegram-token
[telegram]
$telegram_lines

# Discord: Server settings > Integrations > Webhooks > New webhook > Copy URL.
[discord]
$discord_lines

# Any other system: the alert is POSTed as JSON to this https address. With a
# secret set, each request carries X-Watchdog-Timestamp and X-Watchdog-Signature
# (sha256 HMAC of "<timestamp>.<body>") so the receiver can verify the sender.
[webhook]
; url = https://example.com/hooks/beldex
; secret = a-long-random-string

# Dead man's switch. The watchdog requests this address at every interval for
# as long as it runs. Point it at a check on a service such as healthchecks.io
# or Uptime Kuma, and that service alerts you when the pings stop: the one
# case an on-host watchdog cannot report itself (the whole machine is down).
[heartbeat]
; url = https://hc-ping.com/your-check-uuid
interval = 5m

# A second opinion from other nodes (public RPC nodes work). Used to tell a
# stuck node from a stalled network, and to see when the network last received
# an uptime proof from this node. Off unless you list addresses here.
[reference]
; rpc_urls = http://publicnode1.rpcnode.stream:29095, http://publicnode2.rpcnode.stream:29095
interval = 2m

# Read-only status page. It only ever listens on this machine. From elsewhere:
#     ssh -L 8787:127.0.0.1:8787 your-node     then open http://127.0.0.1:8787/
[status_page]
enabled = $status_enabled
bind = 127.0.0.1
port = $status_port

# Before restarting a hung daemon the watchdog saves evidence (thread states,
# process details, recent log lines) under <state_dir>/diagnostics.
[diagnostics]
enabled = yes
# Number of evidence bundles to keep.
keep = 10
# Also save gdb backtraces of every thread (needs gdb and root). Most useful
# for a bug report about the hang.
capture_gdb = no
# Lines of the daemon's journal to save. 0 = none.
journal_lines = 200
""")


def render(values: Dict[str, str]) -> str:
    merged = dict(DEFAULTS)
    merged.update(values)
    return _TEMPLATE.substitute(merged)


def example_config() -> str:
    return render({})
