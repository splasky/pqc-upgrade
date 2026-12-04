import contextlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from pqc_upgrade import cli


class CliTests(unittest.TestCase):
    def test_config_aliases_and_includes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config"
            config.write_text("Host=one two * !ignored\nInclude a.conf\nHost one\n")
            (root / "a.conf").write_text('Include "b.conf"\nHost four\n')
            (root / "b.conf").write_text("HOST three\n")
            self.assertEqual(list(dict.fromkeys(cli.discover(config, root))),
                             ["one", "two", "three", "four"])

    def test_incomplete_key_exchange(self):
        self.assertIsNone(cli.completed_kex(
            "debug1: kex: algorithm: mlkem768x25519-sha256\nHost key verification failed."
        ))

    def test_destination_key_exchange(self):
        for name in (*cli.PQC, "curve25519-sha256"):
            with self.subTest(name=name):
                self.assertEqual(cli.completed_kex(
                    f"debug1: kex: algorithm: {name}\ndebug1: SSH2_MSG_NEWKEYS received\n"
                ), name)

    @patch("pqc_upgrade.cli.subprocess.run")
    def test_proxy_stderr_does_not_prove_destination_kex(self, run):
        run.return_value = subprocess.CompletedProcess([], 255, b"",
            b"debug1: kex: algorithm: mlkem768x25519-sha256\n"
            b"debug1: SSH2_MSG_NEWKEYS received\n")
        self.assertIsNone(cli.probe("target")[0])

    @patch("pqc_upgrade.cli.subprocess.run", side_effect=subprocess.TimeoutExpired("ssh", 15))
    def test_timeout(self, _run):
        self.assertEqual(cli.probe("target"), (None, "connection timed out"))

    @patch("pqc_upgrade.cli.check")
    def test_menu_selection_and_all(self, check):
        with patch("builtins.input", side_effect=["1", "0", "1", "2", "2", "5"]):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.menu(["one", "two"], cli.PQC), 0)
        self.assertEqual([call.args[0] for call in check.call_args_list],
                         ["two", "one", "two"])

    @patch("pqc_upgrade.cli.check")
    @patch("pqc_upgrade.cli.subprocess.check_output", return_value="mlkem768x25519-sha256\n")
    def test_check_exit_codes(self, _output, check):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".ssh").mkdir()
            (root / ".ssh/config").write_text("Host one two\n")
            with patch("pqc_upgrade.cli.Path.home", return_value=root):
                for results, expected in [(["pqc", "pqc"], 0), (["classical", "unverified"], 1)]:
                    check.side_effect = results
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        self.assertEqual(cli.main(["--all"]), expected)
                    self.assertIn("2 PQC" if expected == 0 else "1 classical, 1 unverified",
                                  output.getvalue())
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    cli.main(["missing"])
                self.assertEqual(error.exception.code, 2)

    @patch("pqc_upgrade.cli.subprocess.run", return_value=subprocess.CompletedProcess([], 0))
    @patch("pqc_upgrade.cli.subprocess.check_output", return_value="hostname host\nport 22\n")
    @patch("pqc_upgrade.cli.probe", return_value=("curve25519-sha256", ""))
    @patch("pqc_upgrade.cli.remote", return_value=0)
    @patch("pqc_upgrade.cli.verify_login")
    def test_update_commits_only_after_fresh_login(self, login, remote, *_):
        for success, action in [(True, "commit"), (False, "rollback")]:
            with self.subTest(success=success), contextlib.redirect_stdout(io.StringIO()):
                remote.reset_mock()
                login.return_value = success
                self.assertEqual(cli.update("target", preview=False, algorithms=()), success)
                login.assert_called_with("target", ())
                self.assertEqual([call.args[3] for call in remote.call_args_list],
                                 ["diagnose", "apply", action])

    @patch("pqc_upgrade.cli.update", return_value=True)
    def test_update_menu_authentication(self, update):
        with patch("builtins.input", side_effect=["3", "1", "", "4", "1", "p", "5"]):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.menu(["dietpi"], cli.PQC), 0)
        self.assertEqual([call.kwargs["authentication"] for call in update.call_args_list],
                         [(), cli.PASSWORD])

    @patch("pqc_upgrade.cli.probe", side_effect=[
        ("curve25519-sha256", ""), (cli.PQC[0], ""),
    ])
    def test_forced_pqc_does_not_pass_default_check(self, _probe):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli.check_hosts(["openwrt"], cli.PQC), 1)
        self.assertIn("server supports PQC", output.getvalue())
        self.assertIn("0 PQC, 1 classical", output.getvalue())

    def test_remote_privileges(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            identity = root / "id"
            sudo = root / "sudo"
            for uid, action, with_sudo, expected in [
                (0, "apply", False, "ran"),
                (1000, "diagnose", False, "ran"),
                (1000, "apply", False, "sudo is unavailable"),
                (1000, "apply", True, "via sudo\nran"),
            ]:
                with self.subTest(uid=uid, action=action, sudo=with_sudo):
                    identity.write_text(f"#!/bin/sh\necho {uid}\n")
                    identity.chmod(0o700)
                    if with_sudo:
                        sudo.write_text('#!/bin/sh\necho "via sudo"\nshift\nexec "$@"\n')
                        sudo.chmod(0o700)
                    with patch("pqc_upgrade.cli.subprocess.run") as run:
                        cli.remote(root / "socket", "target", "echo ran", action, "a")
                        command = run.call_args.args[0][-1]
                    result = subprocess.run(["/bin/sh", "-c", command],
                                            env={**os.environ, "PATH": directory},
                                            capture_output=True, text=True)
                    self.assertIn(expected, (result.stdout + result.stderr).strip())
                    self.assertEqual(result.returncode, int("unavailable" in expected))

    def test_openwrt_diagnose_is_read_only(self):
        script = Path(cli.__file__).with_name("remote.sh").read_text()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release = root / "os-release"
            release.write_text("ID=openwrt\nVERSION_ID=test\n")
            state = root / "state"
            script = script.replace("/etc/os-release", str(release))
            script = script.replace("/run/pqc-upgrade", str(state))
            result = subprocess.run(["/bin/sh", "-c", script, "test", "diagnose", "a"],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 4, result.stderr)
            self.assertIn("Platform: openwrt:test", result.stdout)
            self.assertIn("Read-only support", result.stdout)
            self.assertFalse(state.exists())
