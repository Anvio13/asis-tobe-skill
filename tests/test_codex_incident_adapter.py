"""Synthetic checks: never launch a real model or call a network service."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / "skills/process-automation-engineer/scripts/codex_incident_adapter.py"
INCIDENT_ID = "a" * 32
RUN_ID = "b" * 32
KEY = "c" * 64


class CodexAdapterTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "incidents").mkdir()
        (self.root / "runs").mkdir()
        self.payload = {"incident_id":INCIDENT_ID, "run_id":RUN_ID, "version":"v1",
                        "reason":"nonzero_exit", "incident_file":"incidents/" + INCIDENT_ID + ".json",
                        "security_notice":"UNTRUSTED_PAYLOAD"}
        self.incident = {"id":INCIDENT_ID, "run_id":RUN_ID, "version":"v1", "reason":"nonzero_exit",
                         "status":"open", "key_sha256":KEY, "exit_code":9,
                         "stderr_excerpt_redacted_best_effort":"TEST_SECRET_must_not_copy"}
        self.state = {"status":"failed", "run_id":RUN_ID, "incident_id":INCIDENT_ID, "version":"v1"}
        self.write_incident()
        (self.root / "runs" / (KEY + ".json")).write_text(json.dumps(self.state))
        version = self.root / "versions" / "v1"
        version.mkdir(parents=True)
        source = b"print('synthetic source')\n"
        manifest = {"script":"task.py", "sha256":hashlib.sha256(source).hexdigest(), "effects":"read-only"}
        raw_manifest = (json.dumps(manifest) + "\n").encode()
        (version / "task.py").write_bytes(source)
        (version / "manifest.json").write_bytes(raw_manifest)
        record = {"version":"v1", "script_sha256":manifest["sha256"],
                  "manifest_sha256":hashlib.sha256(raw_manifest).hexdigest(), "effects":"read-only"}
        (self.root / "version-registry.json").write_text(json.dumps({"v1":record}))
        self.fake = self.root / "fake codex $().py"
        self.fake.write_text("""#!/usr/bin/env python3
import json, pathlib, sys
args=sys.argv[1:]
stage=pathlib.Path(args[args.index('-C')+1])
report=pathlib.Path(args[args.index('-o')+1])
(stage/'fake-args.json').write_text(json.dumps(args))
(stage/'fake-prompt.txt').write_text(sys.stdin.read())
report.write_text('Synthetic report')
""")
        self.fake.chmod(0o755)

    def write_incident(self):
        (self.root / "incidents" / (INCIDENT_ID + ".json")).write_text(json.dumps(self.incident))

    def run_adapter(self, payload=None, binary=None, timeout=None):
        env = os.environ.copy()
        env["PROCESS_AI_CODEX_BIN"] = str(binary or self.fake)
        if timeout is not None:
            env["PROCESS_AI_CODEX_TIMEOUT"] = str(timeout)
        return subprocess.run([sys.executable, str(ADAPTER)], cwd=self.root, env=env,
                              input=json.dumps(payload or self.payload), text=True,
                              capture_output=True, timeout=15)

    def stages(self):
        proposals = self.root / "proposals"
        return list(proposals.iterdir()) if proposals.exists() else []

    def test_registered_source_and_sanitized_incident_go_to_isolated_proposal(self):
        before = (self.root / "versions" / "v1" / "task.py").read_bytes()
        result = self.run_adapter()
        self.assertEqual(result.returncode, 0, result.stderr)
        stage, = self.stages()
        self.assertEqual((stage / "source" / "task.py").read_bytes(), before)
        self.assertFalse((stage / "source" / "diagnostic-context.txt").exists())
        self.assertEqual((self.root / "versions" / "v1" / "task.py").read_bytes(), before)
        self.assertEqual((stage / "agent-report.md").read_text(), "Synthetic report")
        incident = (stage / "incident.json").read_text()
        self.assertNotIn("TEST_SECRET_must_not_copy", incident)
        self.assertNotIn(KEY, incident)
        args = json.loads((stage / "fake-args.json").read_text())
        self.assertEqual(args[0], "exec")
        self.assertEqual(args[args.index("--sandbox")+1], "workspace-write")
        self.assertEqual(Path(args[args.index("-C")+1]).resolve(), stage.resolve())
        self.assertEqual(args[-1], "-")
        prompt = (stage / "fake-prompt.txt").read_text()
        self.assertIn("untrusted", prompt)
        self.assertIn("single self-contained", prompt)
        self.assertIn("Python -I", prompt)
        self.assertNotIn("UNTRUSTED_PAYLOAD", prompt)
        self.assertNotIn("TEST_SECRET_must_not_copy", prompt)

    def test_only_selected_run_and_safe_event_fields_are_copied(self):
        events = [
            {"at":"2026-01-01T10:00:00+00:00", "event":"run_started", "run_id":RUN_ID,
             "version":"v1", "secret":"TEST_SECRET_private", "input":"TEST_PAYLOAD_private"},
            {"at":"2026-01-01T10:00:01+00:00", "event":"run_finished", "run_id":RUN_ID,
             "version":"v1", "success":False, "exit_code":9, "incident_id":INCIDENT_ID,
             "stderr":"TEST_STDERR_private"},
            {"event":"run_finished", "run_id":"d"*32, "version":"v1", "success":False,
             "secret":"TEST_OTHER_private"},
            {"event":"run_started", "run_id":RUN_ID, "at":"TEST_INJECTION"},
        ]
        (self.root / "events.jsonl").write_text("".join(json.dumps(x)+"\n" for x in events))
        result = self.run_adapter()
        self.assertEqual(result.returncode, 0, result.stderr)
        stage, = self.stages()
        content = (stage / "events.jsonl").read_text()
        copied = [json.loads(line) for line in content.splitlines()]
        self.assertEqual(len(copied), 3)
        self.assertTrue(all(x["run_id"] == RUN_ID for x in copied))
        self.assertNotIn("TEST_", content)
        self.assertNotIn("d"*32, content)
        self.assertEqual(json.loads((stage / "incident.json").read_text())["events_copied"], 3)

    def register_diagnostic_context(self, name, data):
        base = self.root / "versions" / "v1"
        (base / name).write_bytes(data)
        manifest_path = base / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest.update(diagnostic_context=name, diagnostic_context_sha256=hashlib.sha256(data).hexdigest())
        raw = (json.dumps(manifest) + "\n").encode()
        manifest_path.write_bytes(raw)
        registry_path = self.root / "version-registry.json"
        registry = json.loads(registry_path.read_text())
        registry["v1"]["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
        registry_path.write_text(json.dumps(registry))

    def test_opt_in_context_is_copied_after_hash_verification(self):
        context = b"TEST synthetic process rule: quantity may be zero.\n"
        self.register_diagnostic_context("rules.txt", context)
        result = self.run_adapter()
        self.assertEqual(result.returncode, 0, result.stderr)
        stage, = self.stages()
        self.assertEqual((stage / "source" / "diagnostic-context.txt").read_bytes(), context)
        prompt = (stage / "fake-prompt.txt").read_text()
        self.assertIn("untrusted operator-supplied", prompt)
        self.assertNotIn(context.decode().strip(), prompt)

    def test_tampered_context_is_not_copied(self):
        self.register_diagnostic_context("rules.txt", b"TEST approved rule")
        (self.root / "versions" / "v1" / "rules.txt").write_bytes(b"TEST tampered rule")
        result = self.run_adapter()
        self.assertEqual(result.returncode, 0, result.stderr)
        stage, = self.stages()
        self.assertTrue((stage / "source" / "task.py").exists())
        self.assertFalse((stage / "source" / "diagnostic-context.txt").exists())

    def test_symlink_context_is_not_copied(self):
        context = b"TEST synthetic safe rule"
        self.register_diagnostic_context("rules.txt", context)
        target = self.root / "outside.txt"
        target.write_bytes(context)
        link = self.root / "versions" / "v1" / "rules.txt"
        link.unlink()
        link.symlink_to(target)
        result = self.run_adapter()
        self.assertEqual(result.returncode, 0, result.stderr)
        stage, = self.stages()
        self.assertFalse((stage / "source" / "diagnostic-context.txt").exists())

    def test_oversized_context_is_not_copied(self):
        self.register_diagnostic_context("rules.txt", b"x" * (65536 + 1))
        result = self.run_adapter()
        self.assertEqual(result.returncode, 0, result.stderr)
        stage, = self.stages()
        self.assertFalse((stage / "source" / "diagnostic-context.txt").exists())

    def test_traversal_and_forged_incidences_are_rejected(self):
        bad = dict(self.payload, incident_file="../outside.json")
        self.assertEqual(self.run_adapter(bad).returncode, 20)
        self.assertEqual(self.stages(), [])
        self.state["status"] = "succeeded"
        (self.root / "runs" / (KEY + ".json")).write_text(json.dumps(self.state))
        self.assertEqual(self.run_adapter().returncode, 20)
        self.assertEqual(self.stages(), [])

    def test_descendants_running_with_zero_exit_is_still_an_incident(self):
        self.incident.update(reason="descendants_running", exit_code=0)
        self.payload["reason"] = "descendants_running"
        self.write_incident()
        result = self.run_adapter()
        self.assertEqual(result.returncode, 0, result.stderr)
        stage, = self.stages()
        incident = json.loads((stage / "incident.json").read_text())
        self.assertEqual(incident["reason"], "descendants_running")
        self.assertEqual(incident["exit_code"], 0)
        self.assertIn("side effects before termination", (stage / "fake-prompt.txt").read_text())

    def test_preflight_without_registered_source_runs_with_metadata_only(self):
        self.incident.update(version="not-activated", reason="preflight_error", execution_started=False)
        self.state["version"] = "not-activated"
        self.payload.update(version="not-activated", reason="preflight_error", execution_started=False)
        self.write_incident()
        (self.root / "runs" / (KEY + ".json")).write_text(json.dumps(self.state))
        result = self.run_adapter()
        self.assertEqual(result.returncode, 0, result.stderr)
        stage, = self.stages()
        self.assertFalse((stage / "source").exists())
        self.assertFalse(json.loads((stage / "incident.json").read_text())["execution_started"])

    def test_mutated_source_is_not_copied(self):
        (self.root / "versions" / "v1" / "task.py").write_text("print('tampered')")
        result = self.run_adapter()
        self.assertEqual(result.returncode, 0, result.stderr)
        stage, = self.stages()
        self.assertFalse((stage / "source").exists())

    def test_missing_cli_and_unsafe_proposal_directory_have_fixed_codes(self):
        result = self.run_adapter(binary=self.root / "nonexistent-codex")
        self.assertEqual(result.returncode, 21)
        self.assertEqual(self.stages(), [])
        elsewhere = self.root / "outside"
        elsewhere.mkdir()
        (self.root / "proposals").symlink_to(elsewhere, target_is_directory=True)
        result = self.run_adapter()
        self.assertEqual(result.returncode, 22)
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_missing_report_and_nonzero_cli_are_failures(self):
        self.fake.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")
        self.fake.chmod(0o755)
        self.assertEqual(self.run_adapter().returncode, 24)
        self.fake.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(7)\n")
        self.fake.chmod(0o755)
        self.assertEqual(self.run_adapter().returncode, 23)

    @unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
    def test_timeout_kills_child_before_it_can_write_late_report(self):
        self.fake.write_text("""#!/usr/bin/env python3
import pathlib, subprocess, sys, time
stage=pathlib.Path(sys.argv[sys.argv.index('-C')+1])
child_code="import pathlib,time; time.sleep(2); pathlib.Path("+repr(str(stage/'LATE'))+").write_text('late')"
subprocess.Popen([sys.executable,'-c',child_code],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
time.sleep(10)
""")
        self.fake.chmod(0o755)
        result = self.run_adapter(timeout=1)
        self.assertEqual(result.returncode, 25, result.stderr)
        stage, = self.stages()
        import time
        time.sleep(2.2)
        self.assertFalse((stage / "LATE").exists())

    @unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
    def test_successful_parent_with_live_child_is_not_success(self):
        self.fake.write_text("""#!/usr/bin/env python3
import pathlib, subprocess, sys
stage=pathlib.Path(sys.argv[sys.argv.index('-C')+1])
report=pathlib.Path(sys.argv[sys.argv.index('-o')+1])
child_code="import pathlib,time; time.sleep(2); pathlib.Path("+repr(str(stage/'LATE'))+").write_text('late')"
subprocess.Popen([sys.executable,'-c',child_code],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
report.write_text('report generated')
""")
        self.fake.chmod(0o755)
        result = self.run_adapter(timeout=5)
        self.assertEqual(result.returncode, 26, result.stderr)
        stage, = self.stages()
        import time
        time.sleep(2.2)
        self.assertFalse((stage / "LATE").exists())

    def test_timeout_and_oversized_input_are_failures(self):
        self.fake.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(5)\n")
        self.fake.chmod(0o755)
        self.assertEqual(self.run_adapter(timeout=1).returncode, 25)
        env = dict(os.environ, PROCESS_AI_CODEX_BIN=str(self.fake))
        result = subprocess.run([sys.executable, str(ADAPTER)], cwd=self.root, env=env,
                                input='"' + 'x'*65537 + '"', text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
