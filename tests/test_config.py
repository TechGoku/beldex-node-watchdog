"""Configuration: strict validation, and refusal of unsafe files."""

from __future__ import annotations

import os
import unittest

from beldex_watchdog import template
from beldex_watchdog.config import ConfigError, Secret, load_config, parse_endpoint
from beldex_watchdog.util import resolve_executable

from .helpers import TempDirMixin, make_config, write_config

TOKEN = "123456789:" + "A" * 35
HAVE_SYSTEMCTL = resolve_executable("systemctl") is not None


class Loading(TempDirMixin, unittest.TestCase):
    def problems(self, **kwargs: object) -> str:
        with self.assertRaises(ConfigError) as caught:
            make_config(self.tmp, **kwargs)  # type: ignore[arg-type]
        return str(caught.exception)

    def problems_after(self, old: str, new: str, **kwargs: object) -> str:
        """Write the base config, swap one piece of text, and return the resulting problems."""
        path = write_config(self.tmp, **kwargs)  # type: ignore[arg-type]
        with open(path, encoding="utf-8") as handle:
            content = handle.read()
        self.assertIn(old, content)
        write_config(self.tmp, text=content.replace(old, new))
        with self.assertRaises(ConfigError) as caught:
            load_config(path)
        return str(caught.exception)

    def test_a_minimal_config_gets_safe_defaults(self) -> None:
        config = make_config(self.tmp)
        node = config.nodes[0]
        self.assertFalse(node.auto_restart, "restarting must be an explicit choice")
        self.assertFalse(node.restart_when_down)
        self.assertEqual(node.rpc.path, "/json_rpc")
        self.assertEqual(node.restart_command, ("systemctl", "--no-ask-password", "restart", "--", "beldex-node.service"))
        self.assertEqual(config.thresholds.wedge_after, 180.0)
        self.assertEqual(config.status_page.bind, "127.0.0.1")
        self.assertIsNone(config.telegram)
        self.assertTrue(any("auto_restart is off" in warning for warning in config.warnings))

    def test_a_misspelt_setting_is_an_error_with_a_suggestion(self) -> None:
        text = self.problems(node="auto_restrat = yes")
        self.assertIn("unknown setting 'auto_restrat'", text)
        self.assertIn("Did you mean 'auto_restart'?", text)

    def test_an_unknown_section_is_an_error(self) -> None:
        self.assertIn("unknown section [telegramm]", self.problems(extra="[telegramm]\nchat_id = 1\n"))

    def test_every_problem_is_reported_at_once(self) -> None:
        text = self.problems(thresholds="rpc_timeout = soon\nmax_restarts = 0", alerts="min_severity = loud")
        for expected in ("rpc_timeout", "max_restarts", "min_severity"):
            self.assertIn(expected, text)

    def test_thresholds_must_be_consistent(self) -> None:
        self.assertIn("stall_warn_after", self.problems(thresholds="stall_warn_after = 1h\nstall_crit_after = 10m"))
        self.assertIn("disk_crit_below", self.problems(thresholds="disk_warn_below = 1G\ndisk_crit_below = 5G"))

    def test_the_status_page_refuses_to_listen_on_the_network(self) -> None:
        for address in ("0.0.0.0", "192.168.1.20", "::"):
            with self.subTest(address=address):
                text = self.problems_after("enabled = no", "enabled = yes\nbind = %s" % address)
                self.assertIn("only listens on this machine", text)

    def test_a_setting_given_twice_is_an_error(self) -> None:
        self.assertIn("already exists", self.problems(node="unit = other.service"))

    def test_node_and_unit_names_cannot_smuggle_options_or_paths(self) -> None:
        for unit in ("--now.service", "-h.service", "a b.service", "beldex-node", "x;reboot.service"):
            with self.subTest(unit=unit):
                self.assertIn("systemd service name", self.problems_after("unit = beldex-node.service", "unit = %s" % unit))
        for name in ("../../etc", "a/b", "", "x" * 40, "a b"):
            with self.subTest(name=name):
                self.assertIn("node", self.problems_after("[node:main]", "[node:%s]" % name))

    def test_the_systemd_scope_must_be_system_or_user(self) -> None:
        self.assertEqual(make_config(self.tmp).nodes[0].systemd_scope, "system")
        self.assertEqual(make_config(self.tmp, node="systemd_scope = user").nodes[0].systemd_scope, "user")
        self.assertIn("must be one of: system, user", self.problems(node="systemd_scope = root"))
        self.assertIn("only meaningful together with 'unit'", self.problems_after("unit = beldex-node.service", "process_name = beldexd\nsystemd_scope = user"))

    def test_two_nodes_cannot_share_one_rpc_address(self) -> None:
        text = self.problems(extra="[node:second]\nrpc_url = http://127.0.0.1:19091\nunit = beldex-node@02.service\n")
        self.assertIn("use the same rpc_url", text)

    def test_auto_restart_needs_a_way_to_restart(self) -> None:
        text = self.problems_after("unit = beldex-node.service", "process_name = beldexd", node="auto_restart = yes")
        self.assertIn("needs either 'unit' or 'restart_command'", text)

    def test_a_restart_command_must_exist(self) -> None:
        self.assertIn("was not found", self.problems(node="auto_restart = yes\nrestart_command = /no/such/program now"))

    def test_restart_command_is_split_like_a_shell_would_but_never_run_by_one(self) -> None:
        config = make_config(self.tmp, node='auto_restart = yes\nrestart_command = /bin/sh -c "echo a; echo b"')
        self.assertEqual(config.nodes[0].restart_command, ("/bin/sh", "-c", "echo a; echo b"))

    def test_restart_on_stall_needs_a_reference_node(self) -> None:
        self.assertIn("restart_on_stall needs [reference]", self.problems(node="restart_on_stall = yes\nrestart_command = /bin/sh -c true"))

    def test_durations_and_sizes_are_parsed(self) -> None:
        config = make_config(self.tmp, thresholds="wedge_after = 5m\ndisk_warn_below = 20G\ndisk_crit_below = 500M\nproof_warn_after = 80m")
        self.assertEqual(config.thresholds.wedge_after, 300.0)
        self.assertEqual(config.thresholds.disk_warn_below, 20 * 1024**3)
        self.assertEqual(config.thresholds.disk_crit_below, 500 * 1024**2)
        self.assertEqual(config.thresholds.proof_warn_after, 4800.0)
        self.assertIsNone(config.thresholds.proof_crit_after)


class Secrets(TempDirMixin, unittest.TestCase):
    TELEGRAM = "[telegram]\nbot_token = %s\nchat_id = -1001234567890\n" % TOKEN

    def test_a_world_readable_config_with_secrets_is_refused(self) -> None:
        path = write_config(self.tmp, extra=self.TELEGRAM, mode=0o644)
        with self.assertRaises(ConfigError) as caught:
            load_config(path)
        self.assertIn("every user on this machine can read it", str(caught.exception))
        self.assertIn("chmod 600", str(caught.exception))
        self.assertNotIn(TOKEN, str(caught.exception))

    def test_a_config_others_can_write_is_refused_even_without_secrets(self) -> None:
        path = write_config(self.tmp, mode=0o666)
        with self.assertRaises(ConfigError) as caught:
            load_config(path)
        self.assertIn("writable by other users", str(caught.exception))

    def test_a_readable_config_without_secrets_is_fine(self) -> None:
        self.assertEqual(len(load_config(write_config(self.tmp, mode=0o644)).nodes), 1)

    def test_secrets_never_appear_in_repr_or_str(self) -> None:
        config = load_config(write_config(self.tmp, extra=self.TELEGRAM))
        assert config.telegram is not None
        self.assertNotIn(TOKEN, repr(config))
        self.assertNotIn(TOKEN, str(config.telegram))
        self.assertEqual(repr(Secret("hunter2")), "Secret(***)")
        self.assertEqual(config.telegram.bot_token.reveal(), TOKEN)
        self.assertEqual(config.secret_values(), [TOKEN])

    def test_a_secret_can_come_from_a_private_file(self) -> None:
        token_file = os.path.join(self.tmp, "token")
        with open(token_file, "w", encoding="utf-8") as handle:
            handle.write(TOKEN + "\n")
        os.chmod(token_file, 0o600)
        config = load_config(write_config(self.tmp, extra="[telegram]\nbot_token_file = token\nchat_id = 42\n", mode=0o644))
        assert config.telegram is not None
        self.assertEqual(config.telegram.bot_token.reveal(), TOKEN)

    def test_a_readable_secret_file_is_refused(self) -> None:
        token_file = os.path.join(self.tmp, "token")
        with open(token_file, "w", encoding="utf-8") as handle:
            handle.write(TOKEN + "\n")
        os.chmod(token_file, 0o644)
        with self.assertRaises(ConfigError) as caught:
            load_config(write_config(self.tmp, extra="[telegram]\nbot_token_file = token\nchat_id = 42\n"))
        self.assertIn("every user on this machine can read it", str(caught.exception))

    def test_alert_addresses_are_validated(self) -> None:
        cases = {
            "[telegram]\nbot_token = not-a-token\nchat_id = 42\n": "does not look like a Telegram bot token",
            "[telegram]\nbot_token = %s\n" % TOKEN: "chat_id",
            "[discord]\nwebhook_url = https://example.com/api/webhooks/1/abc\n": "discord.com",
            "[discord]\nwebhook_url = http://discord.com/api/webhooks/1/abc\n": "discord.com",
            "[webhook]\nurl = http://example.com/hook\n": "must use https",
            "[webhook]\nsecret = abc\n": "url is empty",
            "[heartbeat]\nurl = http://example.com/ping\n": "must use https",
        }
        for extra, expected in cases.items():
            with self.subTest(extra=extra.splitlines()[0]):
                with self.assertRaises(ConfigError) as caught:
                    load_config(write_config(self.tmp, extra=extra))
                self.assertIn(expected, str(caught.exception))

    def test_a_local_plain_http_webhook_is_allowed_for_testing(self) -> None:
        config = load_config(write_config(self.tmp, extra="[webhook]\nurl = http://127.0.0.1:9000/hook\n"))
        self.assertIsNotNone(config.webhook)


class Endpoints(unittest.TestCase):
    def test_urls_with_credentials_or_odd_schemes_are_rejected(self) -> None:
        for url in ("ftp://127.0.0.1/", "http://user:pw@127.0.0.1:19091", "http:///json_rpc", "http://127.0.0.1:19091/#x", "file:///etc/passwd", "http://exa mple.com/"):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    parse_endpoint(url)

    def test_loopback_detection(self) -> None:
        self.assertTrue(parse_endpoint("http://127.0.0.1:19091").is_loopback)
        self.assertTrue(parse_endpoint("http://localhost:19091").is_loopback)
        self.assertTrue(parse_endpoint("http://[::1]:19091").is_loopback)
        self.assertFalse(parse_endpoint("http://192.168.1.10:19091").is_loopback)
        self.assertEqual(parse_endpoint("https://example.com").port, 443)


class ExampleFile(TempDirMixin, unittest.TestCase):
    def test_the_shipped_example_is_the_template_and_it_loads(self) -> None:
        repo_example = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.example.ini")
        with open(repo_example, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), template.example_config(), "config.example.ini is out of date: regenerate it from template.py")

    @unittest.skipUnless(HAVE_SYSTEMCTL, "needs systemctl for the default restart command")
    def test_the_template_is_a_valid_config(self) -> None:
        path = os.path.join(self.tmp, "config.ini")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(template.render({"state_dir": os.path.join(self.tmp, "state"), "auto_restart": "yes"}))
        os.chmod(path, 0o600)
        config = load_config(path)
        self.assertTrue(config.nodes[0].auto_restart)
        self.assertEqual(config.nodes[0].unit, "beldex-node.service")


if __name__ == "__main__":
    unittest.main()
