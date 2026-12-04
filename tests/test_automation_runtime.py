"""Integration checks against synthetic automations; no network or external APIs."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from argparse import Namespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "skills/process-automation-engineer/scripts/automation_runtime.py"


class RuntimeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def version(self, name, source, effect="read-only"):
        folder = self.root / "versions" / name
        folder.mkdir(parents=True)
        script = folder / "task.py"
        script.write_text(source, encoding="utf-8")
        manifest = {"script":"task.py", "sha256":hashlib.sha256(script.read_bytes()).hexdigest(), "effects":effect}
        (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        return script

    def cmd(self, operation, *args):
        return subprocess.run([sys.executable, str(RUNNER), operation, "--workspace", str(self.root), *args], capture_output=True, text=True, timeout=20)

    def activate(self, name):
        p = self.cmd("activate", "--version", name)
        self.assertEqual(p.returncode, 0, p.stderr)

    def events(self):
        return [json.loads(line) for line in (self.root / "events.jsonl").read_text().splitlines()]

    def incidents(self):
        return [json.loads(p.read_text()) for p in (self.root / "incidents").glob("*.json")]

    def test_success_and_dedup_without_sensitive_output(self):
        self.version("v1", "import sys\nprint('TESTsecret@example.com')\nsys.stderr.write('password=TEST_SECRET_123')\n")
        self.activate("v1")
        first = self.cmd("run", "--idempotency-key", "TEST-key")
        self.assertEqual(first.returncode, 0, first.stderr)
        second = self.cmd("run", "--idempotency-key", "TEST-key")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("Already succeeded", second.stdout)
        self.assertEqual(sum(e["event"] == "run_started" for e in self.events()), 1)
        durable = " ".join(p.read_text() for p in self.root.rglob("*.jsonl"))
        self.assertNotIn("TESTsecret@example.com", durable)
        self.assertNotIn("TEST_SECRET_123", durable)
        self.assertNotIn("TEST-key", durable)

    def test_failure_incident_and_explicit_resolve_before_retry(self):
        self.version("v1", "import sys\nsys.stderr.write('token=TEST_SECRET_123')\nsys.exit(9)\n")
        self.version("v2", "print('fixed')\n")
        self.activate("v1")
        failed = self.cmd("run", "--idempotency-key", "TEST-key")
        self.assertEqual(failed.returncode, 1, failed.stderr)
        incident = self.incidents()[0]
        self.assertEqual(incident["reason"], "nonzero_exit")
        self.assertEqual(incident["exit_code"], 9)
        self.assertNotIn("stderr_excerpt_redacted_best_effort", incident)
        self.activate("v2")
        blocked = self.cmd("run", "--idempotency-key", "TEST-key")
        self.assertEqual(blocked.returncode, 2)
        self.assertIn("unresolved", blocked.stderr)
        reviewed = self.cmd("resolve", "--idempotency-key", "TEST-key", "--resolution", "confirmed-no-effects")
        self.assertEqual(reviewed.returncode, 0, reviewed.stderr)
        done = self.cmd("run", "--idempotency-key", "TEST-key")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([x["event"] for x in self.events()].count("run_resolved"), 1)

    def test_version_rollback_and_tamper_detection(self):
        script = self.version("v1", "print('v1')\n")
        self.version("v2", "print('v2')\n")
        self.activate("v1")
        self.activate("v2")
        self.activate("v1")
        self.assertEqual(json.loads((self.root / "active.json").read_text())["version"], "v1")
        script.write_text("print('tampered')\n")
        p = self.cmd("run", "--idempotency-key", "TEST-tamper")
        self.assertEqual(p.returncode, 2)
        self.assertIn("version_integrity", p.stderr)
        incident = self.incidents()[0]
        self.assertEqual(incident["reason"], "preflight_error")
        self.assertFalse(incident["execution_started"])
        state = json.loads((self.root / "runs" / (incident["key_sha256"] + ".json")).read_text())
        self.assertEqual((state["status"], state["incident_id"], state["run_id"]), ("failed", incident["id"], incident["run_id"]))
        retry = self.cmd("run", "--idempotency-key", "TEST-tamper")
        self.assertEqual(retry.returncode, 2)
        self.assertEqual(len(self.incidents()), 1)

    def test_version_id_cannot_be_reused_after_content_change(self):
        script = self.version("v1", "print('original')\n")
        self.activate("v1")
        script.write_text("print('changed')\n", encoding="utf-8")
        manifest_path = self.root / "versions" / "v1" / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["sha256"] = hashlib.sha256(script.read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        result = self.cmd("activate", "--version", "v1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already registered", result.stderr)

    def test_effects_require_explicit_permission(self):
        self.version("v1", "from pathlib import Path\nPath('TEST-marker').write_text('x')\n", effect="local-write")
        self.activate("v1")
        p = self.cmd("run", "--idempotency-key", "TEST-write")
        self.assertEqual(p.returncode, 2)
        self.assertFalse((self.root / "TEST-marker").exists())
        p = self.cmd("run", "--idempotency-key", "TEST-write", "--allow-local-write")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue((self.root / "TEST-marker").is_file())

    def test_parallel_lock_fails_closed(self):
        self.version("v1", "print('hello')\n")
        self.activate("v1")
        (self.root / ".runtime.lock").write_text("synthetic stale lock")
        p = self.cmd("run", "--idempotency-key", "TEST-lock")
        self.assertEqual(p.returncode, 2)
        self.assertIn("locked", p.stderr)
        self.assertFalse((self.root / "runs").exists())
        self.assertTrue((self.root / ".runtime.lock").exists())

    def test_timeout_creates_incident_and_no_automatic_retry(self):
        self.version("v1", "import time\ntime.sleep(5)\n")
        self.activate("v1")
        p = self.cmd("run", "--idempotency-key", "TEST-timeout", "--timeout", "0.1")
        self.assertEqual(p.returncode, 1)
        self.assertEqual(self.incidents()[0]["reason"], "timeout")
        p = self.cmd("run", "--idempotency-key", "TEST-timeout", "--timeout", "0.1")
        self.assertEqual(p.returncode, 2)
        self.assertEqual(sum(e["event"] == "run_started" for e in self.events()), 1)

    def test_input_key_conflict_and_no_secret_in_state(self):
        self.version("v1", "import json,sys\nx=json.load(sys.stdin)\nassert x['n'] == 2\n")
        self.activate("v1")
        input_file = self.root / "TEST-input.json"
        input_file.write_text('{"n":2,"secret":"TEST_PRIVATE_DATA"}')
        p = self.cmd("run", "--idempotency-key", "TEST-input", "--input", str(input_file))
        self.assertEqual(p.returncode, 0, p.stderr)
        input_file.write_text('{"n":3}')
        p = self.cmd("run", "--idempotency-key", "TEST-input", "--input", str(input_file))
        self.assertEqual(p.returncode, 2)
        self.assertIn("different input", p.stderr)
        self.assertNotIn("TEST_PRIVATE_DATA", (next((self.root/"runs").glob("*.json"))).read_text())

    def test_oversize_input_is_rejected_before_execution(self):
        self.version("v1", "print('hello')\n")
        self.activate("v1")
        input_file = self.root / "TEST-large.json"
        input_file.write_bytes(b" " * (1024 * 1024 + 1))
        result = self.cmd("run", "--idempotency-key", "TEST-large", "--input", str(input_file))
        self.assertEqual(result.returncode, 2)
        self.assertIn("input_invalid", result.stderr)
        self.assertEqual(self.incidents()[0]["preflight_code"], "input_invalid")
        self.assertFalse(any(e["event"] == "run_started" for e in self.events()))

    def test_opt_in_excerpt_redacts_tokens(self):
        self.version("v1", "import sys\nsys.stderr.write('token=TEST_SECRET_ABC')\nsys.exit(1)\n")
        self.activate("v1")
        p = self.cmd("run", "--idempotency-key", "TEST-redact", "--include-stderr")
        self.assertEqual(p.returncode, 1)
        excerpt = self.incidents()[0]["stderr_excerpt_redacted_best_effort"]
        self.assertIn("[REDACTED]", excerpt)
        self.assertNotIn("TEST_SECRET_ABC", excerpt)

    def test_missing_active_creates_deduplicated_preflight_incident(self):
        result = self.cmd("run", "--idempotency-key", "TEST-missing-active")
        self.assertEqual(result.returncode, 2)
        incident = self.incidents()[0]
        self.assertEqual(incident["reason"], "preflight_error")
        self.assertEqual(incident["preflight_code"], "active_missing_or_invalid")
        self.assertEqual(incident["version"], "not-activated")
        self.assertFalse(incident["execution_started"])
        state = json.loads((self.root / "runs" / (incident["key_sha256"] + ".json")).read_text())
        self.assertEqual(state["status"], "failed")
        self.assertEqual((state["run_id"], state["incident_id"]), (incident["run_id"], incident["id"]))
        self.assertEqual(self.cmd("run", "--idempotency-key", "TEST-missing-active").returncode, 2)
        self.assertEqual(len(self.incidents()), 1)
        self.assertEqual(sum(e["event"] == "run_finished" for e in self.events()), 1)

    def test_invalid_input_creates_incident_without_logging_input(self):
        self.version("v1", "print('hello')\n")
        self.activate("v1")
        source = self.root / "TEST-invalid.json"
        source.write_text('{"secret":"TEST_PRIVATE_DATA"')
        result = self.cmd("run", "--idempotency-key", "TEST-invalid-input", "--input", str(source))
        self.assertEqual(result.returncode, 2)
        incident = self.incidents()[0]
        self.assertEqual(incident["preflight_code"], "input_invalid")
        self.assertNotIn("TEST_PRIVATE_DATA", json.dumps(incident))
        self.assertFalse(any(e["event"] == "run_started" for e in self.events()))

    def test_corrected_input_after_resolved_preflight_can_use_same_key(self):
        self.version("v1", "import json,sys\nassert json.load(sys.stdin)['n'] == 2\n")
        self.activate("v1")
        source = self.root / "TEST-fix.json"
        source.write_text('{"n":')
        self.assertEqual(self.cmd("run", "--idempotency-key", "TEST-fix", "--input", str(source)).returncode, 2)
        self.assertEqual(self.cmd("resolve", "--idempotency-key", "TEST-fix", "--resolution", "confirmed-no-effects").returncode, 0)
        source.write_text('{"n":2}')
        result = self.cmd("run", "--idempotency-key", "TEST-fix", "--input", str(source))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.incidents()), 1)

    def test_cleared_key_preflight_error_does_not_overwrite_history(self):
        self.version("v1", "import sys\nsys.exit(1)\n")
        self.activate("v1")
        self.assertEqual(self.cmd("run", "--idempotency-key", "TEST-reuse").returncode, 1)
        self.assertEqual(self.cmd("resolve", "--idempotency-key", "TEST-reuse", "--resolution", "confirmed-no-effects").returncode, 0)
        (self.root / "active.json").unlink()
        result = self.cmd("run", "--idempotency-key", "TEST-reuse")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(len(self.incidents()), 1)
        state = json.loads(next((self.root / "runs").glob("*.json")).read_text())
        self.assertEqual(state["status"], "cleared")

    @unittest.skipUnless(sys.platform != "win32", "POSIX process groups required")
    def test_lingering_descendant_does_not_get_success(self):
        code = "import subprocess,sys\nsubprocess.Popen([sys.executable,'-c',\"import pathlib,time;time.sleep(0.7);pathlib.Path('TEST-lingering').write_text('x')\"], stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
        self.version("v1", code, effect="local-write")
        self.activate("v1")
        result = self.cmd("run", "--idempotency-key", "TEST-descendant", "--allow-local-write")
        time.sleep(1)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertFalse((self.root / "TEST-lingering").exists())
        self.assertEqual(self.incidents()[0]["reason"], "descendants_running")

    @unittest.skipUnless(sys.platform != "win32", "POSIX process groups required")
    def test_timeout_kills_descendant_that_ignores_term(self):
        code = "import subprocess,sys,time\nsubprocess.Popen([sys.executable,'-c',\"import pathlib,signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(1);pathlib.Path('TEST-timeout-child').write_text('x')\"], stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\ntime.sleep(5)\n"
        self.version("v1", code, effect="local-write")
        self.activate("v1")
        result = self.cmd("run", "--idempotency-key", "TEST-timeout-child", "--allow-local-write", "--timeout", "0.3")
        time.sleep(1.1)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertFalse((self.root / "TEST-timeout-child").exists())
        self.assertEqual(self.incidents()[0]["reason"], "timeout")

    def test_deep_input_creates_preflight_incident(self):
        self.version("v1", "print('hello')\n")
        self.activate("v1")
        source = self.root / "TEST-deep.json"
        source.write_text("[" * 2000 + "]" * 2000)
        # Python 3.14's JSON decoder is iterative and accepts this input;
        # use the system 3.9/3.11 interpreter if it reproduces RecursionError.
        python = sys.executable
        try:
            json.loads(source.read_text())
        except RecursionError:
            pass
        else:
            candidate = Path("/usr/bin/python3")
            if not candidate.is_file():
                self.skipTest("No interpreter with a recursive JSON decoder")
            probe = subprocess.run([str(candidate), "-c", "import json,sys;\ntry: json.loads('['*2000+']'*2000)\nexcept RecursionError: sys.exit(42)"], capture_output=True)
            if probe.returncode != 42:
                self.skipTest("System JSON decoder does not raise on nested input")
            python = str(candidate)
        result = subprocess.run([python, str(RUNNER), "run", "--workspace", str(self.root), "--idempotency-key", "TEST-deep", "--input", str(source)], capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(self.incidents()[0]["preflight_code"], "input_invalid")

    def test_recursion_error_from_decoder_is_reported_as_preflight(self):
        self.version("v1", "print('hello')\n")
        self.activate("v1")
        spec = importlib.util.spec_from_file_location("runtime_under_test", RUNNER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        args = Namespace(timeout=30, webhook=None, allow_webhook=False, idempotency_key="TEST-recursion", input=None, allow_local_write=False, allow_external=False, include_stderr=False)
        with mock.patch.object(module, "input_details", side_effect=RecursionError("too deep")):
            self.assertEqual(module.run(self.root, args), 2)
        self.assertEqual(self.incidents()[0]["preflight_code"], "input_invalid")

    def test_webhook_requires_opt_in_and_safe_format_before_execute(self):
        self.version("v1", "print('x')\n")
        self.activate("v1")
        p = self.cmd("run", "--idempotency-key", "TEST-webhook", "--webhook", "https://example.com/hook")
        self.assertEqual(p.returncode, 2)
        self.assertIn("allow-webhook", p.stderr)
        p = self.cmd("run", "--idempotency-key", "TEST-webhook", "--allow-webhook", "--webhook", "https://example.com/hook?token=TEST")
        self.assertEqual(p.returncode, 2)
        self.assertFalse((self.root / "runs").exists())


if __name__ == "__main__":
    unittest.main()
