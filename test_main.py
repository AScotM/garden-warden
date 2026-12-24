"""Offline regression tests. No root privileges or firewall changes required."""
import dataclasses
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import main as warden


FIXTURE = Path(__file__).parent / "examples" / "conntrack.txt"


def record(source="192.168.200.204", destination="192.168.200.201"):
    return (
        f"ipv4 2 tcp 6 120 ESTABLISHED src={source} dst={destination} "
        f"sport=50000 dport=443 src={destination} dst={source} "
        f"sport=443 dport=50000 [ASSURED] mark=0 use=1"
    )


def population(count, ip="8.8.8.8"):
    return warden.SourceSnapshot(ip, "ipv4", connections=count)


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.parser = warden.ConntrackParser()

    def test_extended_ipv4(self):
        entry = self.parser.parse(record())
        self.assertEqual(entry.protocol, "tcp")
        self.assertEqual(entry.state, "ESTABLISHED")
        self.assertEqual(entry.timeout, 120)
        self.assertEqual(entry.original_dport, 443)
        self.assertEqual(entry.reply_src, ipaddress.ip_address("192.168.200.201"))

    def test_udp_status(self):
        entry = self.parser.parse(FIXTURE.read_text().splitlines()[1])
        self.assertEqual(entry.protocol, "udp")
        self.assertEqual(entry.state, "UNREPLIED")
        self.assertEqual(entry.timeout, 25)

    def test_ipv6(self):
        entry = self.parser.parse(FIXTURE.read_text().splitlines()[2])
        self.assertEqual(entry.family, "ipv6")
        self.assertEqual(entry.state, "SYN_SENT")

    def test_legacy_record(self):
        entry = self.parser.parse(record().removeprefix("ipv4 2 "))
        self.assertEqual(entry.family, "ipv4")
        self.assertEqual(entry.timeout, 120)

    def test_invalid_records(self):
        for line in ("", "noise", "tcp src=not-an-ip dst=1.1.1.1",
                     "ipv6 10 tcp 6 50 src=1.1.1.1 dst=8.8.8.8"):
            with self.subTest(line=line):
                self.assertIsNone(self.parser.parse(line))

    def test_bad_port_not_counted(self):
        entry = self.parser.parse(record().replace("dport=443", "dport=99999"))
        self.assertIsNone(entry.original_dport)


class AttributionTests(unittest.TestCase):
    def test_private_and_boundaries(self):
        entry = warden.ConntrackParser().parse(record())
        self.assertFalse(warden.Attribution(warden.Config()).eligible(entry))
        cfg = warden.Config(include_private=True)
        self.assertTrue(warden.Attribution(cfg).eligible(entry))
        cfg.local_networks = warden.parse_networks(["192.168.200.0/24"])
        self.assertFalse(warden.Attribution(cfg).eligible(entry))
        cfg.local_networks = warden.parse_networks(["192.168.200.201/32"])
        self.assertTrue(warden.Attribution(cfg).eligible(entry))
        cfg.trusted_networks = warden.parse_networks(["192.168.200.204/32"])
        self.assertFalse(warden.Attribution(cfg).eligible(entry))

    def test_loopback_independent_of_private(self):
        entry = warden.ConntrackParser().parse(record("127.0.0.1"))
        cfg = warden.Config(include_loopback=True)
        self.assertTrue(warden.Attribution(cfg).eligible(entry))

    def test_guardrails(self):
        target = ipaddress.ip_address("8.8.8.8")
        self.assertFalse(warden.Attribution(warden.Config()).safe_to_enforce(target)[0])
        cfg = warden.Config(local_networks=warden.parse_networks(["192.168.200.0/24"]),
                            trusted_networks=warden.parse_networks(["8.8.8.8/32"]))
        self.assertFalse(warden.Attribution(cfg).safe_to_enforce(target)[0])
        self.assertFalse(warden.Attribution(cfg).safe_to_enforce(ipaddress.ip_address("192.168.200.201"))[0])


class BaselineTests(unittest.TestCase):
    def test_absolute_alert_before_warmup(self):
        baseline = warden.SlidingBaseline(warden.Config())
        result = baseline.classify(population(200), 100.0)
        self.assertEqual(result.severity, "critical")
        self.assertEqual(result.samples, 0)
        self.assertEqual(list(baseline.states[result.ip].history), [])
        self.assertIsNone(result.as_dict()["zscore"])

    def test_statistical_spike_and_cooldown(self):
        cfg = warden.Config(count_warn=1000, count_crit=2000)
        baseline = warden.SlidingBaseline(cfg)
        for t in range(6):
            self.assertIsNone(baseline.classify(population(2), 100 + t))
        first = baseline.classify(population(30), 110)
        self.assertEqual(first.reason, "statistical-spike")
        self.assertTrue(baseline.should_alert(first, 110))
        second = baseline.classify(population(30), 111)
        self.assertIsNotNone(second)
        self.assertFalse(baseline.should_alert(second, 111))
        self.assertTrue(baseline.should_alert(second, 171))

    def test_warning_escalation(self):
        baseline = warden.SlidingBaseline(warden.Config())
        warning = baseline.classify(population(50), 100)
        self.assertTrue(baseline.should_alert(warning, 100))
        critical = baseline.classify(population(200), 101)
        self.assertTrue(baseline.should_alert(critical, 101))

    def test_lru_expiry_and_state_roundtrip(self):
        cfg = warden.Config(max_sources=2, expire_seconds=10)
        baseline = warden.SlidingBaseline(cfg)
        baseline.classify(population(1, "8.8.8.8"), 100)
        baseline.classify(population(1, "1.1.1.1"), 101)
        baseline.classify(population(1, "8.8.8.8"), 102)
        baseline.classify(population(1, "9.9.9.9"), 103)
        self.assertNotIn("1.1.1.1", baseline.states)
        restored = warden.SlidingBaseline(cfg)
        restored.restore(baseline.export())
        self.assertEqual(baseline.export(), restored.export())
        restored.prune(114)
        self.assertEqual(len(restored.states), 0)


class InputTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def consume(self, cfg):
        _, lines = warden.InputSource(cfg).read()
        return list(lines)

    def test_file_limits(self):
        path = self.directory / "input.txt"
        path.write_text("abc\ndef\nlast")
        cfg = warden.Config(conntrack_path=str(path), max_line_size=4)
        self.assertEqual(self.consume(cfg), ["abc", "def", "last"])
        for overrides in ({"max_bytes": 6}, {"max_lines": 2}, {"max_line_size": 2}):
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValueError):
                    self.consume(dataclasses.replace(cfg, **overrides))

    def command(self, body):
        path = self.directory / "fake-conntrack"
        path.write_text("#!" + sys.executable + "\n" + body)
        path.chmod(0o700)
        return warden.Config(source="command", conntrack_command=str(path))

    def test_command_stderr_and_stdout(self):
        cfg = self.command("import sys\nsys.stderr.write('status\\n'*5000)\nprint('one')\nprint('two')\n")
        self.assertEqual(self.consume(cfg), ["one", "two"])

    def test_command_limit(self):
        cfg = self.command("print('x'*20000)\n")
        cfg.max_command_output = 1024
        with self.assertRaisesRegex(ValueError, "byte limit"):
            self.consume(cfg)

    def test_command_timeout(self):
        cfg = self.command("import time\ntime.sleep(10)\n")
        cfg.max_command_seconds = 0.1
        with self.assertRaises(TimeoutError):
            self.consume(cfg)

    def test_command_failure_rejects_partial_result(self):
        cfg = self.command("import sys\nprint('partial')\nsys.exit(1)\n")
        with self.assertRaisesRegex(RuntimeError, "command failed"):
            self.consume(cfg)

    def test_source_limit_rejects_sample(self):
        cfg = warden.Config(conntrack_path=str(FIXTURE), include_private=True,
                            max_sources=2)
        monitor = warden.GardenWarden(cfg)
        with self.assertRaisesRegex(ValueError, "source limit"):
            monitor.cycle()
        self.assertEqual(len(monitor.baseline.states), 0)


class ForensicTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.cfg = warden.Config(conntrack_path=str(FIXTURE), include_private=True)

    def test_complete_cycle_and_snapshot(self):
        monitor = warden.GardenWarden(self.cfg)
        cycle = monitor.cycle()
        self.assertEqual(cycle.parse.parsed_entries, 3)
        self.assertEqual(len(cycle.sources), 3)
        self.assertIn("kernel", cycle.host_context)
        json.loads(warden.Renderer.json(cycle, self.cfg))
        payload = monitor.intelligence.snapshot(cycle, self.cfg)
        self.assertTrue(warden.IntegrityInspector.verify(payload)["valid"])
        payload["cycle"]["intelligence"]["profiles"][0]["connections"] += 1
        self.assertFalse(warden.IntegrityInspector.verify(payload)["valid"])

    def test_malformed_snapshot(self):
        self.assertFalse(warden.IntegrityInspector.verify({"cycle": "broken"})["valid"])

    def test_output_budget_preserves_previous(self):
        path = self.directory / "state.json"
        warden.atomic_json_write(path, {"original": 1})
        previous = path.read_bytes()
        with self.assertRaises(ValueError):
            warden.atomic_json_write(path, {"oversized": "x"*100}, max_bytes=20)
        self.assertEqual(path.read_bytes(), previous)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(list(self.directory.iterdir())), 1)

    def test_state_store(self):
        store = warden.StateStore(str(self.directory / "baseline.json"))
        baseline = warden.SlidingBaseline(self.cfg)
        baseline.classify(population(1), 200)
        store.save(baseline.export())
        restored = warden.SlidingBaseline(self.cfg)
        restored.restore(store.load())
        self.assertEqual(restored.export(), baseline.export())

    def test_comparison_truncation(self):
        self.cfg.profile_limit = 1
        monitor = warden.GardenWarden(self.cfg)
        snapshot = monitor.intelligence.snapshot(monitor.cycle(), self.cfg)
        result = warden.compare_snapshots(snapshot, snapshot)
        self.assertTrue(result["comparison_is_profile_limited"])
        self.assertFalse(result["changed"])

    def test_offline_enforcement_rejected(self):
        self.cfg.enforce = True
        self.cfg.backend = "ipset"
        self.cfg.local_networks = warden.parse_networks(["192.168.200.0/24"])
        with self.assertRaisesRegex(ValueError, "live monitoring"):
            warden.validate(self.cfg)

    def test_no_firewall_calls_by_default(self):
        with patch.object(warden.IPSetEnforcer, "execute") as execute:
            warden.GardenWarden(self.cfg).cycle()
            execute.assert_not_called()


class CLITests(unittest.TestCase):
    def call(self, *args):
        return subprocess.run([sys.executable, str(Path(warden.__file__)), *args],
                              capture_output=True, text=True, timeout=10)

    def test_version(self):
        self.assertIn("2.0.0", self.call("--version").stdout)

    def test_diagnostics(self):
        result = self.call("--diagnostics")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("resource_budget", json.loads(result.stdout))

    def test_cli_export_and_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            output = str(Path(directory) / "snapshot.json")
            result = self.call("--once", "--conntrack-path", str(FIXTURE),
                               "--include-private", "--json", "--forensic-output", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["total_connections"], 3)
            audit = self.call("--audit-snapshot", output)
            self.assertEqual(audit.returncode, 0, audit.stderr)
            self.assertTrue(json.loads(audit.stdout)["verification"]["valid"])

    def test_terminal_sanitization(self):
        self.assertNotIn("\x1b", warden.terminal_safe("\x1b[2J"))


if __name__ == "__main__":
    unittest.main()
