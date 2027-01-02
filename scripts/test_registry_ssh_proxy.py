"""Offline contract tests: every network/privileged command is a local shim."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
HELPER = Path(os.environ.get(
    "SSH_PROXY_HELPER_UNDER_TEST",
    str(HERE.parent / ".github" / "scripts" / "registry-ssh-proxy.sh"),
))
TEMP = "/private/var/folders/l4/r3plyjwj7pz_nq7zz50x04880000gn/T/opencode"
if os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and os.environ.get("RUNNER_OS") == "Linux":
    TEMP = os.environ["RUNNER_TEMP"]
DROPIN = "/etc/systemd/system/docker.service.d/90-linka-registry-ssh.conf"
SHIM = r'''#!/usr/bin/env python3
import json, os, pathlib, signal, socket, subprocess, sys
name = pathlib.Path(sys.argv[0]).name
a = sys.argv[1:]
with open(os.environ["CALLS"], "a") as f:
    f.write(json.dumps([name] + a) + "\n")
if name == "sudo":
    assert a.pop(0) == "-n"
    if os.environ.get("RACE_DROPIN") and a[2:4] == ["sh", "-c"] and "set -C" in a[4]:
        pathlib.Path(a[-1]).write_text("racing unrelated drop-in")
    sys.exit(subprocess.call(a))
if name == "timeout":
    assert a.pop(0) == "30"
    sys.exit(subprocess.call(a))
if name == "systemctl":
    sys.exit(1 if os.environ.get("FAIL_SYSTEMCTL") else 0)
if name == "tail":
    assert a == ["--pid=42424", "-f", "/dev/null"]
    sys.exit(1 if os.environ.get("FAIL_MASTER_WAIT") else 0)
if name == "stat":
    print(oct(os.stat(a[-1]).st_mode & 0o777)[2:])
elif name == "docker":
    if a[0] == "ps":
        print(os.environ.get("CONTAINERS", ""), end="")
    elif a[0] == "info":
        print(os.environ.get("DOCKER_PROXY", "socks5h://127.0.0.1:18443 socks5h://127.0.0.1:18443"))
    else:
        sys.exit(77)
elif name == "ssh":
    p = pathlib.Path(a[a.index("-S") + 1])
    if "-O" in a:
        if a[a.index("-O") + 1] == "check":
            print(os.environ.get("MASTER_CHECK", "Master running (pid=42424)"), file=sys.stderr)
            sys.exit(0)
        if os.environ.get("FAIL_CLOSE"):
            sys.exit(1)
        if not os.environ.get("FAIL_MASTER_WAIT"):
            p.unlink(missing_ok=True)
    else:
        if os.environ.get("SIGNAL_START"):
            os.kill(os.getppid(), signal.SIGTERM)
            sys.exit(1)
        if os.environ.get("FAIL_SSH"):
            sys.exit(1)
        s = socket.socket(socket.AF_UNIX)
        os.chdir(p.parent)
        s.bind(p.name)
        s.close()
'''


class RegistryProxyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="proxy-test.", dir=TEMP)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name in ("ssh", "docker", "sudo", "timeout", "systemctl", "stat", "tail"):
            p = self.bin / name
            p.write_text(SHIM)
            p.chmod(0o700)
        self.dropin = self.root / "systemd" / "90-linka-registry-ssh.conf"
        self.envfile = self.root / "github-env"
        self.envfile.touch()
        self.calls = self.root / "calls"
        self.env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}",
                        RUNNER_TEMP=str(self.root), GITHUB_ENV=str(self.envfile),
                        RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="Linux",
                        REGISTRY_SSH_PRIVATE_KEY="FAKE-PRIVATE-KEY",
                        REGISTRY_SSH_KNOWN_HOSTS="linka.su FAKE-PIN",
                        CALLS=str(self.calls))
        for name in ("REGISTRY_SSH_DIRECTORY", "CONTAINERS", "FAIL_SYSTEMCTL",
                     "FAIL_CLOSE", "FAIL_SSH", "DOCKER_PROXY", "RACE_DROPIN", "SIGNAL_START",
                     "FAIL_MASTER_WAIT", "MASTER_CHECK"):
            self.env.pop(name, None)

    def run_helper(self, action, success=True):
        # Root paths are rewritten only in this test copy, never configurable in production.
        helper = self.root / "helper.sh"
        helper.write_text(HELPER.read_text().replace(DROPIN, str(self.dropin)))
        result = subprocess.run(["bash", str(helper), action], env=self.env,
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        self.assertNotIn("FAKE-PRIVATE-KEY", result.stdout + result.stderr)
        self.assertNotIn("FAKE-PIN", result.stdout + result.stderr)
        return result

    def directory(self):
        return Path(self.envfile.read_text().strip().split("=", 1)[1])

    def recorded(self):
        return [json.loads(s) for s in self.calls.read_text().splitlines()] if self.calls.exists() else []

    def start(self):
        self.run_helper("start")
        self.env["REGISTRY_SSH_DIRECTORY"] = str(self.directory())

    def test_start_flags_permissions_and_daemon_proxy(self):
        self.start()
        d = self.directory()
        self.assertEqual(d.stat().st_mode & 0o777, 0o700)
        for name in ("key", "known_hosts"):
            self.assertEqual((d / name).stat().st_mode & 0o777, 0o600)
        ssh = next(c for c in self.recorded() if c[0] == "ssh")
        for flag in ("-M", "-fN", "-F", "/dev/null", "IdentitiesOnly=yes",
                     "IdentityAgent=none", "BatchMode=yes", "StrictHostKeyChecking=yes",
                     "GlobalKnownHostsFile=/dev/null", "ExitOnForwardFailure=yes",
                     "127.0.0.1:18443", "linka-registry-ci@linka.su"):
            self.assertIn(flag, ssh)
        self.assertIn(f"UserKnownHostsFile={d}/known_hosts", ssh)
        content = self.dropin.read_text()
        self.assertIn('HTTP_PROXY=socks5h://127.0.0.1:18443', content)
        self.assertIn('HTTPS_PROXY=socks5h://127.0.0.1:18443', content)
        self.assertIn('NO_PROXY=ghcr.io,.githubusercontent.com,.github.com', content)
        self.assertNotIn("insecure", content.lower())
        self.run_helper("stop")
        self.assertFalse(d.exists())
        self.assertFalse(self.dropin.exists())
        self.run_helper("stop")

    def test_setup_guards_before_privilege(self):
        for key, value in (("RUNNER_OS", "macOS"), ("RUNNER_ENVIRONMENT", "self-hosted"),
                           ("CONTAINERS", "abc"), ("REGISTRY_SSH_PRIVATE_KEY", ""),
                           ("REGISTRY_SSH_KNOWN_HOSTS", ""), ("GITHUB_ENV", ""),
                           ("RUNNER_TEMP", "")):
            with self.subTest(key=key):
                old = self.env.get(key)
                self.env[key] = value
                self.run_helper("start", False)
                self.assertFalse(any(c[0] == "sudo" for c in self.recorded()))
                if old is None:
                    self.env.pop(key)
                else:
                    self.env[key] = old

    def test_existing_dropin_and_broken_symlink_are_preserved(self):
        self.dropin.parent.mkdir()
        for symlink in (False, True):
            with self.subTest(symlink=symlink):
                if symlink:
                    self.dropin.symlink_to(self.root / "absent")
                else:
                    self.dropin.write_text("unrelated")
                self.run_helper("start", False)
                self.assertFalse(any(c[0] == "sudo" for c in self.recorded()))
                self.assertTrue(self.dropin.is_symlink() if symlink else self.dropin.read_text() == "unrelated")
                self.dropin.unlink()

    def test_ssh_failure_cleans_secrets_without_fallback(self):
        self.env["FAIL_SSH"] = "1"
        self.run_helper("start", False)
        self.assertFalse(self.directory().exists())
        self.assertEqual(len([c for c in self.recorded() if c[0] == "ssh"]), 1)

    def test_restart_failure_cleans_secrets(self):
        self.env["FAIL_SYSTEMCTL"] = "1"
        self.run_helper("start", False)
        self.assertFalse((self.directory() / "key").exists())
        self.assertFalse((self.directory() / "known_hosts").exists())

    def test_close_and_restart_failure_still_clean_secrets(self):
        self.start()
        self.env.update(FAIL_CLOSE="1", FAIL_SYSTEMCTL="1")
        self.run_helper("stop", False)
        self.assertFalse((self.directory() / "key").exists())
        self.assertFalse((self.directory() / "known_hosts").exists())

    def test_wrong_proxy_fails_closed(self):
        self.env["DOCKER_PROXY"] = "http://wrong http://wrong"
        self.run_helper("start", False)
        self.assertFalse((self.directory() / "key").exists())

    def test_stop_rejects_outside_symlink_and_wrong_name(self):
        outside = self.root.parent / ("registry-ssh." + self.root.name.split(".")[1].replace("_", "a"))
        outside.mkdir()
        self.addCleanup(outside.rmdir)
        wrong = self.root / "wrong"
        wrong.mkdir()
        link = self.root / "registry-ssh.link"
        link.symlink_to(wrong, target_is_directory=True)
        for d in (outside, wrong, link):
            with self.subTest(directory=d):
                self.env["REGISTRY_SSH_DIRECTORY"] = str(d)
                self.run_helper("stop", False)
                self.assertTrue(d.exists())
        self.assertEqual(self.recorded(), [])

    def test_stop_preserves_unknown_files_and_changed_dropin(self):
        self.start()
        d = self.directory()
        (d / "unrelated").write_text("keep")
        self.dropin.write_text("someone else's configuration")
        self.run_helper("stop", False)
        self.assertEqual((d / "unrelated").read_text(), "keep")
        self.assertEqual(self.dropin.read_text(), "someone else's configuration")
        self.assertFalse((d / "key").exists())

    def test_cli_and_stop_host_guard(self):
        self.run_helper("unknown", False)
        self.env["RUNNER_OS"] = "macOS"
        self.run_helper("stop", False)
        self.assertEqual(self.recorded(), [])

    def test_exclusive_creation_race_never_overwrites(self):
        self.env["RACE_DROPIN"] = "1"
        self.run_helper("start", False)
        self.assertEqual(self.dropin.read_text(), "racing unrelated drop-in")
        self.assertFalse((self.directory() / "key").exists())

    def test_stop_rejects_nonprivate_directory(self):
        self.start()
        self.directory().chmod(0o755)
        self.run_helper("stop", False)
        self.assertTrue((self.directory() / "key").exists())
        self.directory().chmod(0o700)
        self.run_helper("stop")

    def test_cleanup_never_follows_secret_symlink(self):
        self.start()
        victim = self.root / "unrelated-secret"
        victim.write_text("keep")
        key = self.directory() / "key"
        key.unlink()
        key.symlink_to(victim)
        self.run_helper("stop", False)
        self.assertEqual(victim.read_text(), "keep")
        self.assertTrue(key.is_symlink())
        self.assertFalse((self.directory() / "known_hosts").exists())

    def test_interrupted_start_cleans_secrets(self):
        self.env["SIGNAL_START"] = "1"
        self.run_helper("start", False)
        self.assertFalse((self.directory() / "key").exists())
        self.assertFalse((self.directory() / "known_hosts").exists())

    def test_exit_acknowledgement_without_termination_retains_socket_but_cleans_keys(self):
        self.start()
        self.env["FAIL_MASTER_WAIT"] = "1"
        self.run_helper("stop", False)
        self.assertTrue((self.directory() / "control").exists())
        self.assertFalse((self.directory() / "key").exists())
        self.assertFalse((self.directory() / "known_hosts").exists())
        self.assertTrue(any(c[0] == "tail" for c in self.recorded()))

    def test_master_check_precedes_exit_and_bounded_pid_wait(self):
        self.start()
        self.run_helper("stop")
        calls = self.recorded()
        check = next(i for i, c in enumerate(calls) if c[0] == "ssh" and "check" in c)
        close = next(i for i, c in enumerate(calls) if c[0] == "ssh" and "exit" in c)
        wait = calls.index(["tail", "--pid=42424", "-f", "/dev/null"])
        self.assertLess(check, close)
        self.assertLess(close, wait)
        self.assertIn(["timeout", "30", "tail", "--pid=42424", "-f", "/dev/null"], calls)

    def test_native_crlf_master_reply_is_accepted(self):
        self.start()
        self.env["MASTER_CHECK"] = "Master running (pid=42424)\r"
        self.run_helper("stop")
        self.assertFalse(self.directory().exists())
        self.assertIn(["tail", "--pid=42424", "-f", "/dev/null"], self.recorded())

    def test_invalid_master_pid_never_exits_or_waits_but_cleans_keys(self):
        self.start()
        self.env["MASTER_CHECK"] = "Master running (pid=not-a-pid)"
        self.run_helper("stop", False)
        self.assertTrue((self.directory() / "control").exists())
        self.assertFalse((self.directory() / "key").exists())
        self.assertFalse((self.directory() / "known_hosts").exists())
        calls = self.recorded()
        self.assertFalse(any(c[0] == "ssh" and "exit" in c for c in calls))
        self.assertFalse(any(c[0] == "tail" for c in calls))

    def test_already_closed_qualification_tunnel_needs_no_pid(self):
        self.start()
        (self.directory() / "control").unlink()
        self.run_helper("stop")
        self.assertFalse(self.directory().exists())
        self.assertFalse(any(c[0] == "ssh" and "-O" in c for c in self.recorded()))


if __name__ == "__main__":
    unittest.main()
