"""Command line for the Beldex node watchdog."""

from __future__ import annotations

import argparse
import dataclasses
import getpass
import importlib.util
import json
import logging
import os
import shlex
import shutil
import signal
import sys
import tempfile
import threading
import time
from importlib import resources
from typing import Any, Callable, Dict, List, Optional

from . import __version__, rpc, template
from .alerts import Alert, Channel, Dispatcher, NullDispatcher, RedactingFilter, Redactor, build_channels
from .app import StartupError, Watchdog, overall_state
from .config import DEFAULT_CONFIG_PATH, DEFAULT_STATE_DIR, Config, ConfigError, load_config, parse_endpoint
from .engine import NodeMonitor
from .reference import ReferenceTracker
from .render import Painter, exit_code_for, print_chat_bubble, render_status, terminal_width, use_colour
from .state import MemoryStore, PauseControl
from .util import clean_text, fmt_duration, fmt_utc, parse_duration, run_command

EXIT_OK, EXIT_WARNING, EXIT_CRITICAL, EXIT_USAGE = 0, 1, 2, 3

log = logging.getLogger("beldex_watchdog")


def setup_logging(level: str, redactor: Redactor) -> None:
    handler = logging.StreamHandler(sys.stderr)
    # journald adds its own timestamps; a second one is just noise.
    fmt = "%(levelname)s %(message)s" if os.environ.get("JOURNAL_STREAM") else "%(asctime)s %(levelname)-7s %(message)s"
    handler.setFormatter(logging.Formatter(fmt, "%Y-%m-%d %H:%M:%S"))
    handler.addFilter(RedactingFilter(redactor))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(getattr(logging, level.upper(), logging.INFO))


def _fail(message: str, code: int = EXIT_USAGE) -> int:
    sys.stderr.write(message.rstrip() + "\n")
    return code


def _load(args: argparse.Namespace) -> Config:
    return load_config(args.config)


def _print_warnings(config: Config) -> None:
    for warning in config.warnings:
        sys.stderr.write("note: %s\n" % warning)


# --------------------------------------------------------------------------- #
# run
# --------------------------------------------------------------------------- #


def cmd_run(args: argparse.Namespace) -> int:
    config = _load(args)
    setup_logging(config.watchdog.log_level, Redactor(config.secret_values()))
    for warning in config.warnings:
        log.warning("%s", warning)
    try:
        Watchdog(config).run_forever()
    except StartupError as exc:
        return _fail("Cannot start: %s" % exc)
    return EXIT_OK


# --------------------------------------------------------------------------- #
# check
# --------------------------------------------------------------------------- #


def collect_once(config: Config) -> Dict[str, Any]:
    """Check every node once, judging on that single look, without side effects."""
    instant = dataclasses.replace(config.thresholds, wedge_after=0.0, wedge_min_failures=1, down_after=0.0)
    instant_config = dataclasses.replace(config, thresholds=instant)
    reference = None
    if config.reference.endpoints:
        reference = ReferenceTracker(config.reference, timeout=min(8.0, config.thresholds.rpc_timeout))
    pause = PauseControl(config.watchdog.state_dir)
    store = MemoryStore()
    monitors = [
        NodeMonitor(node, instant_config, store, NullDispatcher(), pause, reference=reference, observe_only=True)
        for node in config.nodes
    ]
    threads = [threading.Thread(target=monitor.tick, daemon=True) for monitor in monitors]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if reference is not None:
        # A second look, now that the reference node knows which master nodes to report on.
        reference.poll_once()
        for monitor in monitors:
            monitor.tick()
    nodes = [monitor.snapshot for monitor in monitors]
    return {
        "generated_at": time.time(),
        "overall": overall_state(nodes),
        "watchdog": {"version": __version__, "host_label": config.watchdog.host_label, "interval": config.watchdog.interval},
        "nodes": nodes,
        "events": [],
        "alerts": {},
    }


def cmd_check(args: argparse.Namespace) -> int:
    config = _load(args)
    logging.getLogger().setLevel(logging.CRITICAL)
    status = collect_once(config)
    if args.json:
        print(json.dumps(status, indent=2, sort_keys=True))
    else:
        _print_warnings(config)
        print(render_status(status, use_colour(sys.stdout), terminal_width(), events=0))
    return exit_code_for(status)


# --------------------------------------------------------------------------- #
# status
# --------------------------------------------------------------------------- #


def cmd_status(args: argparse.Namespace) -> int:
    config = _load(args)
    path = os.path.join(config.watchdog.state_dir, "status.json")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            status = json.load(handle)
    except FileNotFoundError:
        return _fail("The watchdog is not running, or has not written a status yet (no file at %s).\nStart it with: beldex-watchdog run" % path, EXIT_CRITICAL)
    except PermissionError:
        return _fail("%s belongs to the watchdog's user. Run this command as that user or with sudo." % path)
    except (OSError, ValueError) as exc:
        return _fail("Cannot read %s: %s" % (path, clean_text(str(exc), 120)))
    if not isinstance(status, dict):
        return _fail("%s does not contain a status." % path)
    if args.json:
        print(json.dumps(status, indent=2, sort_keys=True))
    else:
        print(render_status(status, use_colour(sys.stdout), terminal_width()))
    age = time.time() - float(status.get("generated_at") or 0)
    if age > 3 * config.watchdog.interval + 30:
        sys.stderr.write("\nThis status is %s old: the watchdog seems to have stopped.\n" % fmt_duration(age))
        return EXIT_CRITICAL
    return exit_code_for(status)


# --------------------------------------------------------------------------- #
# test-alert
# --------------------------------------------------------------------------- #


def cmd_test_alert(args: argparse.Namespace) -> int:
    config = _load(args)
    channels = build_channels(config)
    if not channels:
        return _fail("No alert channel is configured. Add [telegram], [discord] or [webhook] to %s." % config.path)
    dispatcher = Dispatcher(channels, config.watchdog.host_label, redactor=Redactor(config.secret_values()))
    alert = Alert("info", "Test alert", "If you can read this, alerts from this watchdog reach you. Nothing is wrong.", key="test")
    paint = Painter(use_colour(sys.stdout))
    failed = 0
    for name, error in dispatcher.send_now(alert).items():
        if error is None:
            print("%s %s: delivered" % (paint.paint("✔", "ok"), name))
        else:
            failed += 1
            print("%s %s: %s" % (paint.paint("✖", "crit"), name, error))
    return EXIT_CRITICAL if failed else EXIT_OK


# --------------------------------------------------------------------------- #
# pause / resume
# --------------------------------------------------------------------------- #


def _node_or_all(config: Config, name: Optional[str], everything: bool) -> Optional[str]:
    if everything:
        return "*"
    names = [node.name for node in config.nodes]
    if name is None and len(names) == 1:
        return names[0]
    if name in names:
        return name
    return None


def cmd_pause(args: argparse.Namespace) -> int:
    config = _load(args)
    target = _node_or_all(config, args.node, args.all)
    if target is None:
        return _fail("Say which node to pause (%s) or use --all." % ", ".join(node.name for node in config.nodes))
    try:
        seconds = parse_duration(args.duration)
    except ValueError as exc:
        return _fail(str(exc))
    if not 10 <= seconds <= 7 * 86400:
        return _fail("A pause must be between 10s and 7d.")
    until = time.time() + seconds
    try:
        PauseControl(config.watchdog.state_dir).set(target, until)
    except OSError as exc:
        return _fail("Cannot write to %s (%s). Run this as the watchdog's user or with sudo." % (config.watchdog.state_dir, exc.strerror or exc))
    what = "every node" if target == "*" else "node %s" % target
    print("Paused %s until %s (%s). The watchdog keeps watching but sends no alerts and restarts nothing." % (what, fmt_utc(until), fmt_duration(seconds)))
    print("End the pause early with: beldex-watchdog resume%s" % ("" if target == "*" else " " + target))
    return EXIT_OK


def cmd_resume(args: argparse.Namespace) -> int:
    config = _load(args)
    control = PauseControl(config.watchdog.state_dir)
    try:
        if args.node is None or args.all:
            control.clear()
            print("All pauses ended.")
        else:
            if args.node not in [node.name for node in config.nodes]:
                return _fail("There is no node called %s." % clean_text(args.node, 40))
            control.clear(args.node)
            print("Pause ended for node %s." % args.node)
    except OSError as exc:
        return _fail("Cannot write to %s (%s). Run this as the watchdog's user or with sudo." % (config.watchdog.state_dir, exc.strerror or exc))
    return EXIT_OK


# --------------------------------------------------------------------------- #
# init
# --------------------------------------------------------------------------- #

_UNIT_CANDIDATES = ("beldex-node.service", "beldexd.service", "beldex.service")


def detect_unit(runner: Callable[..., Any] = run_command) -> str:
    """The first known beldexd service name that systemd has loaded, or ''."""
    for unit in _UNIT_CANDIDATES:
        result = runner(["systemctl", "show", "--property=LoadState", "--", unit], 5.0)
        if result.ok and "LoadState=loaded" in result.stdout:
            return unit
    return ""


def _ask(prompt: str, default: str = "", secret: bool = False) -> str:
    label = "%s [%s]: " % (prompt, default) if default else "%s: " % prompt
    try:
        answer = getpass.getpass(label) if secret else input(label)
    except EOFError:
        answer = ""
    return answer.strip() or default


def _ask_yes(prompt: str, default: bool) -> bool:
    answer = _ask("%s (%s)" % (prompt, "Y/n" if default else "y/N")).lower()
    if not answer:
        return default
    return answer in ("y", "yes")


def default_state_dir() -> str:
    if os.geteuid() == 0:
        return DEFAULT_STATE_DIR
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "beldex-watchdog")


def cmd_init(args: argparse.Namespace) -> int:
    path = os.path.abspath(args.config)
    if os.path.exists(path) and not args.force:
        return _fail("%s already exists. Use --force to replace it." % path)
    interactive = sys.stdin.isatty() and not args.defaults
    values: Dict[str, str] = {"state_dir": default_state_dir()}
    unit = detect_unit()
    values["process_lines"] = "unit = %s" % (unit or "beldex-node.service")
    paint = Painter(use_colour(sys.stdout))

    if interactive:
        print(paint.bold("Beldex Watchdog setup") + "  (press Enter to accept the value in brackets)\n")
        while True:
            rpc_url = _ask("RPC address of your node", "http://127.0.0.1:19091")
            try:
                endpoint = parse_endpoint(rpc_url, "/json_rpc")
                break
            except ValueError as exc:
                print("  %s" % exc)
        values["rpc_url"] = rpc_url
        reply = rpc.get_info(dataclasses.replace(endpoint, path="/json_rpc" if endpoint.path == "/" else endpoint.path), 5.0)
        if reply.ok and reply.result is not None:
            try:
                info = rpc.parse_info(reply.result)
                extra = "" if info.master_node is None else ", master node: %s" % ("yes" if info.master_node else "no")
                print("  %s it answers: height %s on %s%s" % (paint.paint("✔", "ok"), "{:,}".format(info.height), info.nettype, extra))
            except ValueError as exc:
                print("  %s it answered, but not like a Beldex daemon (%s)" % (paint.paint("▲", "warn"), exc))
        else:
            print("  %s no answer (%s). You can continue and correct rpc_url later." % (paint.paint("▲", "warn"), reply.error or reply.outcome))

        chosen = _ask("systemd service of the daemon (type 'none' if you do not use systemd)", unit or "beldex-node.service")
        without_systemd = chosen.lower() == "none"
        values["process_lines"] = "process_name = beldexd" if without_systemd else "unit = %s" % chosen
        print("\nWhen the daemon hangs, the watchdog can restart it for you, or only tell you.")
        values["auto_restart"] = "yes" if _ask_yes("Restart a hung daemon automatically?", False) else "no"
        if without_systemd and values["auto_restart"] == "yes":
            command = _ask("Command that restarts your daemon (full path, for example /home/mnode/restart-beldexd.sh)")
            if command:
                values["process_lines"] += "\nrestart_command = %s" % command
            else:
                print("  Without a restart command the watchdog can only alert, so auto-restart stays off.")
                values["auto_restart"] = "no"

        print("\nAlerts. Leave an answer empty to skip that channel; what you type is not shown.")
        token = _ask("Telegram bot token", secret=True)
        if token:
            chat = _ask("Telegram chat id (for example -1001234567890)")
            values["telegram_lines"] = "bot_token = %s\nchat_id = %s" % (token, chat)
        hook = _ask("Discord webhook URL", secret=True)
        if hook:
            values["discord_lines"] = "webhook_url = %s" % hook
        values["state_dir"] = _ask("\nDirectory for the watchdog's state and evidence", values["state_dir"])
        if _ask_yes("Serve the read-only status page on this machine (127.0.0.1)?", True):
            values["status_port"] = _ask("Status page port", "8787")
        else:
            values["status_enabled"] = "no"

    content = template.render(values)
    directory = os.path.dirname(path)
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        # Validate a private temporary copy first, so a rejected config never lands at `path`.
        fd, tmp = tempfile.mkstemp(prefix=".config-", dir=directory)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp, 0o600)
    except OSError as exc:
        return _fail("Cannot write to %s: %s" % (directory, exc.strerror or exc))
    try:
        config = load_config(tmp)
    except ConfigError as exc:
        os.unlink(tmp)
        return _fail("The answers do not make a valid configuration, so nothing was written.\n%s" % "\n".join("  - " + p for p in exc.problems))
    os.replace(tmp, path)

    print("\n%s Wrote %s (readable only by you)." % (paint.paint("✔", "ok"), path))
    for warning in config.warnings:
        print("  note: %s" % warning.replace(tmp, path))
    print("\nNext steps:")
    print("  1. Look at the node right now:      beldex-watchdog --config %s check" % shlex.quote(path))
    if config.channel_names():
        print("  2. Make sure alerts reach you:      beldex-watchdog --config %s test-alert" % shlex.quote(path))
    else:
        print("  2. Add an alert channel ([telegram] or [discord]) to the file, then run test-alert")
    print("  3. Start watching:                  beldex-watchdog --config %s run" % shlex.quote(path))
    print("     (to keep it running across reboots, install the systemd unit from deploy/; see the README)")
    return EXIT_OK


# --------------------------------------------------------------------------- #
# demo
# --------------------------------------------------------------------------- #


class ConsoleChannel(Channel):
    """Prints each alert as a chat bubble, so the demo shows what would be sent."""

    name = "console"

    def __init__(self, host_label: str) -> None:
        self.host_label = host_label
        self.colour = use_colour(sys.stdout)

    def send(self, alert: Alert, text: str) -> None:
        print_chat_bubble(text, colour=self.colour)


_DEMO_CONFIG = """\
[watchdog]
host_label = demo-machine
interval = 2s
state_dir = {state_dir}

[node:demo]
rpc_url = http://127.0.0.1:{sim_port}
pid_file = {pid_file}
process_name = beldexd-sim
master_node = yes
auto_restart = yes
restart_command = {restart_command}

[thresholds]
rpc_timeout = 1500ms
wedge_after = 8s
wedge_min_failures = 3
startup_grace = 5s
down_after = 6s
stall_warn_after = 20s
stall_crit_after = 40s
restart_timeout = 30s
restart_window = 10m

[alerts]
notify_on_start = yes

[status_page]
enabled = {page_enabled}
port = {page_port}
"""


def _load_script(path: str) -> Any:
    spec = importlib.util.spec_from_file_location("beldex_watchdog_demo_sim", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load the simulator")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def cmd_demo(args: argparse.Namespace) -> int:
    paint = Painter(use_colour(sys.stdout))
    demo_dir = tempfile.mkdtemp(prefix="beldex-watchdog-demo-")
    os.chmod(demo_dir, 0o700)
    sim_script = os.path.join(demo_dir, "sim.py")
    with open(sim_script, "wb") as handle:
        handle.write(resources.files(__package__).joinpath("sim.py").read_bytes())
    sim = _load_script(sim_script)
    config_path = os.path.join(demo_dir, "config.ini")
    restart_command = " ".join(shlex.quote(part) for part in (sys.executable, "-I", sim_script, "restart", "--dir", demo_dir))
    with open(os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as handle:
        handle.write(_DEMO_CONFIG.format(
            state_dir=os.path.join(demo_dir, "state"), sim_port=args.sim_port, pid_file=os.path.join(demo_dir, "sim.pid"),
            restart_command=restart_command, page_enabled="no" if args.no_page else "yes", page_port=args.port,
        ))

    def say(step: str, message: str) -> None:
        print("\n%s %s" % (paint.paint(step, "info", bold=True), paint.bold(message)))
        sys.stdout.flush()

    def interrupt(signum: int, frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)  # so `kill` cleans up exactly like Ctrl+C

    watchdog = None
    passed = False
    try:
        sim.update_control(demo_dir, port=args.sim_port, block_time=3.0, owner_pid=os.getpid())
        sim.spawn(demo_dir)
        config = load_config(config_path)
        setup_logging("debug" if args.verbose else "error", Redactor())
        watchdog = Watchdog(config, channels=[ConsoleChannel(config.watchdog.host_label)])
        watchdog.start()
        monitor = watchdog.monitors[0]
        stop = watchdog.stop_event

        def wait_for(condition: Callable[[], bool], timeout: float) -> bool:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if condition():
                    return True
                if stop.wait(0.25):
                    return False
            return False

        print(paint.bold("Beldex Watchdog demo") + ": a pretend node on this machine, no real Beldex daemon involved.")
        if watchdog.status_server is not None:
            print("Status page: %s   (open it in a browser and watch it change)" % paint.bold(watchdog.status_server.url))
        print("Everything is sped up: a real watchdog waits 3 minutes before calling a daemon hung; this demo waits 8 seconds.")

        say("1/5", "A healthy node.")
        ok = wait_for(lambda: monitor.state == "healthy", 20)
        stop.wait(args.pace)

        say("2/5", "The daemon hangs: it stops answering but its process stays alive. Nothing appears in its log.")
        sim.update_control(demo_dir, mode="wedge")
        ok = wait_for(lambda: monitor.state in ("unresponsive", "wedged", "restarting"), 20) and ok

        say("3/5", "The watchdog confirms the hang, saves evidence, and restarts the node.")
        ok = wait_for(lambda: len(monitor.restart_history) >= 1 and monitor.last_restart_ok is not None, 60) and ok
        bundles = os.path.join(demo_dir, "state", "diagnostics")
        if os.path.isdir(bundles) and os.listdir(bundles):
            print("  Evidence bundle: %s" % os.path.join(bundles, sorted(os.listdir(bundles))[-1]))

        say("4/5", "The node comes back and the watchdog reports the recovery.")
        ok = wait_for(lambda: monitor.state == "healthy", 60) and ok
        stop.wait(args.pace)

        say("5/5", "The network decommissions the master node. The watchdog cannot fix that, so it alerts.")
        sim.update_control(demo_dir, add=["decommissioned"])
        ok = wait_for(lambda: monitor.state == "critical", 20) and ok
        stop.wait(args.pace)
        sim.update_control(demo_dir, remove=["decommissioned"])
        ok = wait_for(lambda: monitor.state == "healthy", 30) and ok
        stop.wait(2.0)
        passed = ok and monitor.last_restart_ok is True

        if args.once:
            print("\n%s" % (paint.paint("Demo finished: every step behaved as expected.", "ok", bold=True) if passed
                            else paint.paint("Demo finished, but a step did not behave as expected.", "crit", bold=True)))
        else:
            print("\n%s The demo node keeps running so you can explore the status page. Press Ctrl+C to stop." % paint.paint("Done.", "ok", bold=True))
            print("Try breaking it yourself from another terminal, for example:")
            print("  %s -I %s set --dir %s --mode wedge" % (shlex.quote(sys.executable), shlex.quote(sim_script), shlex.quote(demo_dir)))
            print("  %s -I %s set --dir %s --flag proof_stale" % (shlex.quote(sys.executable), shlex.quote(sim_script), shlex.quote(demo_dir)))
            try:
                while not stop.wait(1.0):
                    pass
            except KeyboardInterrupt:
                pass
    except KeyboardInterrupt:
        pass
    except (ConfigError, StartupError, RuntimeError, OSError) as exc:
        return _fail("The demo could not start: %s" % exc)
    finally:
        if watchdog is not None:
            watchdog.shutdown()
        try:
            sim.stop_sim(demo_dir)
        except Exception:
            pass
        if args.keep:
            print("Kept the demo files in %s" % demo_dir)
        else:
            shutil.rmtree(demo_dir, ignore_errors=True)
    return EXIT_OK if (passed or not args.once) else EXIT_WARNING


# --------------------------------------------------------------------------- #
# entry point
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="beldex-watchdog",
        description="Watches a Beldex daemon, alerts you when something is wrong, and can restart it when it hangs.",
        epilog="Exit codes for check and status: 0 healthy, 1 warning, 2 critical, 3 configuration or usage error.",
    )
    parser.add_argument("--config", "-c", default=os.environ.get("BELDEX_WATCHDOG_CONFIG", DEFAULT_CONFIG_PATH),
                        help="configuration file (default: $BELDEX_WATCHDOG_CONFIG or %s)" % DEFAULT_CONFIG_PATH)
    parser.add_argument("--version", action="version", version="beldex-watchdog %s" % __version__)
    sub = parser.add_subparsers(dest="command", metavar="command")
    # --config is accepted before or after the command; SUPPRESS keeps the
    # value given before the command when it is not repeated after it.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", "-c", default=argparse.SUPPRESS, help="configuration file")

    sub.add_parser("run", parents=[common], help="run the watchdog in the foreground (systemd keeps it running)").set_defaults(func=cmd_run)

    cmd = sub.add_parser("check", parents=[common], help="check every node once and print the result")
    cmd.add_argument("--json", action="store_true", help="print machine-readable JSON")
    cmd.set_defaults(func=cmd_check)

    cmd = sub.add_parser("status", parents=[common], help="show what the running watchdog currently sees")
    cmd.add_argument("--json", action="store_true", help="print machine-readable JSON")
    cmd.set_defaults(func=cmd_status)

    sub.add_parser("test-alert", parents=[common], help="send a test message to every alert channel").set_defaults(func=cmd_test_alert)

    cmd = sub.add_parser("pause", parents=[common], help="pause alerts and restarts during maintenance")
    cmd.add_argument("node", nargs="?", help="node name (optional when only one node is configured)")
    cmd.add_argument("duration", help="how long, for example 30m or 2h")
    cmd.add_argument("--all", action="store_true", help="pause every node")
    cmd.set_defaults(func=cmd_pause)

    cmd = sub.add_parser("resume", parents=[common], help="end a pause")
    cmd.add_argument("node", nargs="?", help="node name (default: every node)")
    cmd.add_argument("--all", action="store_true", help="end every pause")
    cmd.set_defaults(func=cmd_resume)

    cmd = sub.add_parser("init", parents=[common], help="create a configuration file, asking a few questions")
    cmd.add_argument("--defaults", action="store_true", help="write the commented template without asking")
    cmd.add_argument("--force", action="store_true", help="replace an existing file")
    cmd.set_defaults(func=cmd_init)

    cmd = sub.add_parser("demo", help="try it with a simulated node (no Beldex daemon needed)")
    cmd.add_argument("--port", type=int, default=8787, help="status page port (default 8787)")
    cmd.add_argument("--sim-port", type=int, default=19991, help="port for the simulated node (default 19991)")
    cmd.add_argument("--pace", type=float, default=8.0, help="seconds to linger on each step (default 8)")
    cmd.add_argument("--once", action="store_true", help="exit when the scripted steps are done")
    cmd.add_argument("--no-page", action="store_true", help="do not serve the status page")
    cmd.add_argument("--keep", action="store_true", help="keep the demo files (config, state, evidence)")
    cmd.add_argument("--verbose", action="store_true", help="show the watchdog's log")
    cmd.set_defaults(func=cmd_demo)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return EXIT_USAGE
    try:
        return int(args.func(args))
    except ConfigError as exc:
        return _fail(str(exc))
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
