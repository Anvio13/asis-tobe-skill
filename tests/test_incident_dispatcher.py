"""Exercise the local handoff with synthetic incidents and a fake agent adapter."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DISPATCHER = ROOT / "skills/process-automation-engineer/scripts/incident_dispatcher.py"
INCIDENT = "a" * 32
RUN_ID = "b" * 32
KEY = "c" * 64


class DispatcherTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.ws = Path(self.temp.name)
        (self.ws / "incidents").mkdir()
        (self.ws / "runs").mkdir()
        (self.ws / "incidents" / (INCIDENT + ".json")).write_text(json.dumps({
            "id": INCIDENT, "run_id": RUN_ID, "key_sha256": KEY, "version": "v1",
            "reason": "nonzero_exit", "status": "open",
            "stderr_excerpt_redacted_best_effort": "TEST_SECRET do not transmit"
        }))
        (self.ws / "runs" / (KEY + ".json")).write_text(json.dumps({
            "run_id": RUN_ID, "incident_id": INCIDENT, "version": "v1", "status": "failed"
        }))
        self.adapter = self.ws / "fake-agent"
        self.adapter.write_text("""#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
payload = json.load(sys.stdin)
payload['inherited_test_secret'] = os.environ.get('TEST_AGENT_SECRET')
payload['config_bin'] = os.environ.get('PROCESS_AI_CODEX_BIN')
payload['config_timeout'] = os.environ.get('PROCESS_AI_CODEX_TIMEOUT')
with Path('calls.jsonl').open('a') as f:
    f.write(json.dumps(payload) + '\\n')
mode = Path('mode').read_text()
if mode == 'timeout':
    time.sleep(4)
if mode == 'fail':
    sys.exit(7)
""")
        self.adapter.chmod(0o700)
        (self.ws / "mode").write_text("ok")

    def cli(self, *args):
        return subprocess.run([sys.executable, str(DISPATCHER), *map(str, args)],
                              capture_output=True, text=True, timeout=10,
                              env={**os.environ, "TEST_AGENT_SECRET":"TEST_DO_NOT_INHERIT",
                                   "PROCESS_AI_CODEX_BIN":"/example/trusted-codex",
                                   "PROCESS_AI_CODEX_TIMEOUT":"42"})

    def dispatch(self, *args):
        return self.cli("dispatch", "--workspace", self.ws, "--adapter", self.adapter, *args)

    def state(self):
        return json.loads((self.ws / "dispatch" / (INCIDENT + ".json")).read_text())

    def calls(self):
        path = self.ws / "calls.jsonl"
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []

    def test_explicit_opt_in_and_success_do_not_duplicate_or_leak_excerpt(self):
        self.assertEqual(self.dispatch().returncode, 2)
        self.assertEqual(self.calls(), [])
        first = self.dispatch("--enable-agent", "--max-attempts", "2")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(self.state()["status"], "adapter_completed")
        self.assertFalse(self.state()["agent_completion_confirmed"])
        self.assertEqual(self.calls()[0]["incident_id"], INCIDENT)
        self.assertNotIn("TEST_SECRET", json.dumps(self.calls()))
        self.assertIsNone(self.calls()[0]["inherited_test_secret"])
        self.assertEqual(self.calls()[0]["config_bin"], "/example/trusted-codex")
        self.assertEqual(self.calls()[0]["config_timeout"], "42")
        self.assertEqual(self.dispatch("--enable-agent").returncode, 0)
        self.assertEqual(len(self.calls()), 1)

    def test_failure_requires_attestation_and_uses_bounded_retry(self):
        (self.ws / "mode").write_text("fail")
        result = self.dispatch("--enable-agent", "--max-attempts", "2")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.state()["status"], "adapter_failed")
        self.assertEqual(self.dispatch("--enable-agent").returncode, 0)
        self.assertEqual(len(self.calls()), 1)
        retry = ("retry", "--workspace", self.ws, "--incident-id", INCIDENT)
        self.assertEqual(self.cli(*retry).returncode, 2)
        self.assertEqual(self.cli(*retry, "--confirm-safe-to-retry").returncode, 0)
        (self.ws / "mode").write_text("fail")
        self.assertEqual(self.dispatch("--enable-agent", "--max-attempts", "5").returncode, 1)
        self.assertEqual(self.state()["attempts"], 2)
        self.assertEqual(self.state()["max_attempts"], 2)
        self.assertEqual(self.cli(*retry, "--confirm-safe-to-retry").returncode, 2)

    def test_timeout_remains_uncertain_until_manual_attestation(self):
        (self.ws / "mode").write_text("timeout")
        result = self.dispatch("--enable-agent", "--max-attempts", "2", "--timeout", "1")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.state()["status"], "timeout")
        self.assertEqual(self.dispatch("--enable-agent").returncode, 0)
        self.assertEqual(len(self.calls()), 1)
        self.assertEqual(self.cli("retry", "--workspace", self.ws, "--incident-id", INCIDENT,
                                  "--confirm-safe-to-retry").returncode, 0)
        (self.ws / "mode").write_text("ok")
        self.assertEqual(self.dispatch("--enable-agent").returncode, 0)
        self.assertEqual(len(self.calls()), 2)

    def test_unfinalized_runtime_incident_is_not_dispatched(self):
        state = self.ws / "runs" / (KEY + ".json")
        data = json.loads(state.read_text())
        data["status"] = "running"
        state.write_text(json.dumps(data))
        self.assertEqual(self.dispatch("--enable-agent").returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertFalse((self.ws / "dispatch").exists())

    def test_default_limit_one_incident_per_dispatch(self):
        second_id, second_key, second_run = "d" * 32, "e" * 64, "f" * 32
        (self.ws / "incidents" / (second_id + ".json")).write_text(json.dumps({
            "id":second_id, "run_id":second_run, "key_sha256":second_key,
            "version":"v1", "reason":"timeout", "status":"open"}))
        (self.ws / "runs" / (second_key + ".json")).write_text(json.dumps({
            "run_id":second_run, "incident_id":second_id, "version":"v1", "status":"failed"}))
        self.assertEqual(self.dispatch("--enable-agent").returncode, 0)
        self.assertEqual(len(self.calls()), 1)
        self.assertEqual(self.dispatch("--enable-agent").returncode, 0)
        self.assertEqual(len(self.calls()), 2)
        self.assertNotEqual(self.calls()[0]["incident_id"], self.calls()[1]["incident_id"])

    def test_live_descendants_after_zero_exit_are_dispatched_once(self):
        incident_file = self.ws / "incidents" / (INCIDENT + ".json")
        incident = json.loads(incident_file.read_text())
        incident.update(reason="descendants_running", exit_code=0)
        incident_file.write_text(json.dumps(incident))
        result = self.dispatch("--enable-agent")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls()[0]["reason"], "descendants_running")
        self.assertEqual(self.state()["status"], "adapter_completed")
        self.assertEqual(self.dispatch("--enable-agent").returncode, 0)
        self.assertEqual(len(self.calls()), 1)

    def test_preflight_failure_reports_no_execution(self):
        incident_file = self.ws / "incidents" / (INCIDENT + ".json")
        incident = json.loads(incident_file.read_text())
        incident.update(reason="preflight_error", execution_started=False)
        incident_file.write_text(json.dumps(incident))
        self.assertEqual(self.dispatch("--enable-agent").returncode, 0)
        self.assertIs(self.calls()[0]["execution_started"], False)
        self.assertEqual(self.calls()[0]["reason"], "preflight_error")

    def test_runtime_failure_flows_to_fake_agent_without_duplicate(self):
        workspace = self.ws / "integration"
        version = workspace / "versions" / "v1"
        version.mkdir(parents=True)
        script = version / "task.py"
        script.write_text("import sys\nsys.exit(1)\n")
        (version / "manifest.json").write_text(json.dumps({
            "script":"task.py", "sha256":hashlib.sha256(script.read_bytes()).hexdigest(),
            "effects":"read-only"}))
        runtime = ROOT / "skills/process-automation-engineer/scripts/automation_runtime.py"
        def run(*args):
            return subprocess.run([sys.executable,str(runtime),*map(str,args)],
                                  capture_output=True,text=True,timeout=10)
        self.assertEqual(run("activate","--workspace",workspace,"--version","v1").returncode,0)
        self.assertEqual(run("run","--workspace",workspace,"--idempotency-key","TEST-failed").returncode,1)
        (workspace / "mode").write_text("ok")
        args=("dispatch","--workspace",workspace,"--adapter",self.adapter,"--enable-agent")
        first=self.cli(*args)
        self.assertEqual(first.returncode,0,first.stderr)
        payloads=[json.loads(line) for line in (workspace / "calls.jsonl").read_text().splitlines()]
        incidents=list((workspace / "incidents").glob("*.json"))
        self.assertEqual(len(payloads),1)
        self.assertEqual(payloads[0]["incident_id"],incidents[0].stem)
        self.assertEqual(self.cli(*args).returncode,0)
        self.assertEqual(len((workspace / "calls.jsonl").read_text().splitlines()),1)

    def test_lock_blocks_concurrent_or_crashed_dispatcher(self):
        (self.ws / ".dispatcher.lock").write_text('{}')
        self.assertEqual(self.dispatch("--enable-agent").returncode, 2)
        self.assertEqual(self.calls(), [])


if __name__ == "__main__":
    unittest.main()
