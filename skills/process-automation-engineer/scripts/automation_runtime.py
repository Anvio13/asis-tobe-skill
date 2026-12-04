#!/usr/bin/env python3
"""Small local automation runner. Trusted code only; this is NOT an OS sandbox.

Workspace layout: versions/<version>/manifest.json and task.py. A manifest is
{"script":"task.py", "sha256":"<script sha256>", "effects":"read-only"}.
Effects may be read-only, local-write, or external. These labels are assertions,
not enforced isolation. Operators must provide OS permissions/sandboxing.
No automatic retries, self-modification, promotion, scheduler, or LLM calls.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

MAX_INPUT = 1024 * 1024
MAX_EXCERPT = 2048
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def atomic_json(path, value):
    """Replace a state file atomically on the same filesystem."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".pending-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(value, f, ensure_ascii=False, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def event(root, kind, **fields):
    record = {"at": now(), "event": kind, **fields}
    data = (json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(str(root / "events.jsonl"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        # Workspace lock serializes this runtime's writers. Other writers must
        # not write to this file; this isn't a distributed logging service.
        sent = 0
        while sent < len(data):
            sent += os.write(fd, data[sent:])
        os.fsync(fd)
    finally:
        os.close(fd)


def read_json(path):
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


@contextlib.contextmanager
def lock(root):
    root.mkdir(parents=True, exist_ok=True)
    path = root / ".runtime.lock"
    try:
        fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise ValueError("Workspace locked. Verify the previous process and its effects before manually removing .runtime.lock.")
    try:
        os.write(fd, (json.dumps({"pid": os.getpid(), "created": now()}) + "\n").encode())
        os.fsync(fd)
        os.close(fd)
        fd = None
        yield
    finally:
        if fd is not None:
            os.close(fd)
        path.unlink(missing_ok=True)


def load_version(root, version):
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version) or version in (".", ".."):
        raise ValueError("Invalid version name")
    base = (root / "versions" / version).resolve()
    versions_root = (root / "versions").resolve()
    if base.parent != versions_root or not base.is_dir():
        raise ValueError("Version directory is missing or outside versions/")
    manifest_path = base / "manifest.json"
    if manifest_path.is_symlink():
        raise ValueError("Symlink manifest is not allowed")
    raw = manifest_path.read_bytes()
    manifest = json.loads(raw.decode("utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("Manifest must be an object")
    rel = manifest.get("script")
    if not isinstance(rel, str) or not rel or Path(rel).is_absolute():
        raise ValueError("Manifest script must be a relative path")
    candidate = base / rel
    if candidate.is_symlink() or candidate.resolve().parent != base:
        raise ValueError("Script must be a direct non-symlink file in the version directory")
    script = candidate.resolve(strict=True)
    if not script.is_file() or script.suffix != ".py":
        raise ValueError("Only trusted local .py scripts are supported")
    effect = manifest.get("effects")
    if effect not in ("read-only", "local-write", "external"):
        raise ValueError("Manifest effects must be read-only, local-write, or external")
    script_hash = digest(script.read_bytes())
    if manifest.get("sha256") != script_hash:
        raise ValueError("Script SHA-256 does not match manifest")
    return {"version": version, "manifest_sha256": digest(raw), "script_sha256": script_hash, "effects": effect}, script


def activate(root, version):
    with lock(root):
        current, _ = load_version(root, version)
        registry_path = root / "version-registry.json"
        registry = read_json(registry_path) if registry_path.exists() else {}
        if not isinstance(registry, dict):
            raise ValueError("Invalid version registry")
        registered = registry.get(version)
        if registered is not None and registered != current:
            raise ValueError("Version identifier already registered with different contents; create a new version")
        if registered is None:
            registry[version] = current
            atomic_json(registry_path, registry)
        previous = read_json(root / "active.json") if (root / "active.json").exists() else None
        atomic_json(root / "active.json", current)
        event(root, "version_activated", version=version, previous_version=previous.get("version") if previous else None, script_sha256=current["script_sha256"])
    print("Activated " + version)


def redact_excerpt(data):
    # Heuristic only: can miss personal data, secrets, or structured credentials.
    text = data.decode("utf-8", "replace")[-MAX_EXCERPT:]
    text = re.sub(r"(?i)(bearer\s+)[^\s,;]+", r"\1[REDACTED]", text)
    text = re.sub(r"(?i)((?:api[_-]?key|token|password|secret|authorization)\s*[:=]\s*)[^\s,;]+", r"\1[REDACTED]", text)
    for key, value in os.environ.items():
        if value and len(value) >= 6 and re.search(r"(?i)secret|token|password|api.?key", key):
            text = text.replace(value, "[REDACTED]")
    return text


def collect_stderr(stream, result):
    tail = bytearray()
    count = 0
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            count += len(chunk)
            tail.extend(chunk)
            if len(tail) > MAX_EXCERPT * 4:
                del tail[:-MAX_EXCERPT * 4]
    finally:
        stream.close()
        result.update(count=count, tail=bytes(tail))


def stop_process(proc):
    # A POSIX process group is terminated when possible. A child can escape
    # the group; Windows child trees need an external supervisor/job object.
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except ProcessLookupError:
            pass
        proc.wait()
    # The leader may exit on SIGTERM while other members remain alive.
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def stop_lingering_group(pgid):
    """After leader exit, fail closed if the original POSIX group still exists.

    This cannot detect descendants that intentionally escape the group/session.
    A permission error is treated as uncertainty, never as proof of completion.
    """
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    return True


def execute(script, root, input_data, timeout):
    # stdout is discarded; stderr is held in a bounded in-memory tail. Neither
    # is persisted unless the operator explicitly opts into a redacted excerpt.
    # No portable descendant-process check is available on Windows without a
    # Job Object. Refuse execution instead of claiming uncertain completion.
    if os.name != "posix":
        raise OSError("POSIX process groups required; use an external supervisor on this platform")
    source = None
    if input_data is not None:
        source = tempfile.TemporaryFile(mode="w+b")
        source.write(input_data)
        source.seek(0)
        stdin = source
    else:
        stdin = subprocess.DEVNULL
    env = {"PATH": os.defpath, "LANG": "C.UTF-8", "PYTHONIOENCODING": "utf-8"}
    if os.name == "nt" and "SystemRoot" in os.environ:
        env["SystemRoot"] = os.environ["SystemRoot"]
    start = time.monotonic()
    data = {}
    try:
        proc = subprocess.Popen([sys.executable, "-I", str(script)], cwd=str(root), stdin=stdin,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env,
                                start_new_session=(os.name == "posix"))
        thread = threading.Thread(target=collect_stderr, args=(proc.stderr, data), daemon=True)
        thread.start()
        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            stop_process(proc)
        lingering = stop_lingering_group(proc.pid)
        thread.join(timeout=3)
        return {"exit_code": proc.returncode, "timed_out": timed_out,
                "descendants_running": lingering,
                "elapsed_ms": int((time.monotonic()-start)*1000),
                "stderr_bytes": data.get("count"), "tail": data.get("tail", b"")}
    finally:
        if source:
            source.close()


def notify(url, payload):
    # No authentication, redirects, retries, or arbitrary headers supported.
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Webhook must be an HTTPS URL without userinfo, query or fragment")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type":"application/json"}, method="POST")
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=5) as response:
            return 200 <= response.status < 300
    except (OSError, urllib.error.URLError, ValueError):
        return False


def input_details(path):
    if path is None:
        return None, None
    with path.open("rb") as source:
        content = source.read(MAX_INPUT + 1)
    if len(content) > MAX_INPUT:
        raise ValueError("Input JSON is larger than 1 MiB")
    json.loads(content.decode("utf-8"))
    return digest(content), content


def key_hash(key):
    if not isinstance(key, str) or not key or len(key) > 512:
        raise ValueError("Idempotency key must be 1..512 characters")
    return digest(key.encode("utf-8"))


def preflight_incident(root, hashed_key, state_path, current, code, input_sha=None):
    """Record an unstarted run once. Persistence failures require outside monitoring."""
    version = "not-activated"
    script_sha = None
    if isinstance(current, dict):
        candidate = current.get("version")
        if isinstance(candidate, str) and VERSION_RE.fullmatch(candidate):
            version = candidate
        candidate_hash = current.get("script_sha256")
        if isinstance(candidate_hash, str) and re.fullmatch(r"[a-f0-9]{64}", candidate_hash):
            script_sha = candidate_hash
    run_id = uuid.uuid4().hex
    incident_id = uuid.uuid4().hex
    timestamp = now()
    incident = {"id":incident_id, "run_id":run_id, "key_sha256":hashed_key,
                "version":version, "script_sha256":script_sha, "reason":"preflight_error",
                "exit_code":None, "at":timestamp, "stderr_bytes":0, "status":"open",
                "preflight_code":code, "execution_started":False}
    state = {"run_id":run_id, "key_sha256":hashed_key, "input_sha256":input_sha,
             "version":version, "script_sha256":script_sha, "status":"failed",
             "started_at":timestamp, "finished_at":timestamp, "incident_id":incident_id,
             "execution_started":False, "preflight_code":code}
    # The dispatcher waits for matching failed state, which is written last.
    atomic_json(root / "incidents" / (incident_id + ".json"), incident)
    event(root, "run_finished", run_id=run_id, version=version, success=False,
          exit_code=None, timed_out=False, elapsed_ms=0, incident_id=incident_id,
          preflight_code=code, execution_started=False)
    atomic_json(state_path, state)
    return incident


def report_preflight(root, args, hashed_key, state_path, old, current, code, input_sha=None):
    # Never overwrite previously completed/cleared history to report malformed
    # retries. The scheduler must monitor the exit code for that situation.
    if old is not None:
        raise ValueError("Preflight failure for a previously used key; no new incident created")
    incident = preflight_incident(root, hashed_key, state_path, current, code, input_sha)
    if args.webhook:
        delivered = notify(args.webhook, {"incident_id":incident["id"], "run_id":incident["run_id"],
                                           "version":incident["version"], "reason":incident["reason"]})
        event(root, "incident_notification", incident_id=incident["id"], delivered=delivered)
    print("Preflight failed (" + code + "); local incident: " + incident["id"], file=sys.stderr)
    return 2


def run(root, args):
    if not math.isfinite(args.timeout) or args.timeout <= 0 or args.timeout > 86400:
        raise ValueError("Timeout must be > 0 and <= 86400 seconds")
    if args.webhook and not args.allow_webhook:
        raise ValueError("Webhook requires --allow-webhook")
    if args.webhook:
        parsed = urllib.parse.urlsplit(args.webhook)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Webhook must be an HTTPS URL without credentials, query or fragment")
    hashed_key = key_hash(args.idempotency_key)
    with lock(root):
        state_path = root / "runs" / (hashed_key + ".json")
        old = read_json(state_path) if state_path.exists() else None
        if old is not None and old.get("status") not in ("succeeded", "cleared"):
            raise ValueError("Key has an unresolved run; investigate and explicitly resolve it before retrying")
        current = None
        try:
            current = read_json(root / "active.json")
            if not isinstance(current, dict) or not isinstance(current.get("version"), str):
                raise ValueError("invalid active version")
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
            return report_preflight(root, args, hashed_key, state_path, old, current, "active_missing_or_invalid")
        try:
            verified, script = load_version(root, current["version"])
            if current != verified:
                raise ValueError("Active version changed after activation")
        except (OSError, ValueError, KeyError, UnicodeDecodeError, RecursionError):
            return report_preflight(root, args, hashed_key, state_path, old, current, "version_integrity")
        if current["effects"] == "local-write" and not args.allow_local_write:
            raise ValueError("local-write requires --allow-local-write")
        if current["effects"] == "external" and not args.allow_external:
            raise ValueError("external effects require --allow-external")
        try:
            input_sha, input_data = input_details(args.input)
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
            return report_preflight(root, args, hashed_key, state_path, old, current, "input_invalid")
        if old is not None:
            # A resolved preflight incident proves this runtime did not start
            # the script, so correcting the previously unreadable input is safe.
            if old.get("input_sha256") != input_sha and not (old.get("status") == "cleared" and old.get("execution_started") is False):
                raise ValueError("Idempotency key already used with different input")
            if old.get("status") == "succeeded":
                print("Already succeeded; no execution")
                return 0
        run_id = uuid.uuid4().hex
        state = {"run_id": run_id, "key_sha256": hashed_key, "input_sha256": input_sha,
                 "version": current["version"], "script_sha256": current["script_sha256"],
                 "status":"running", "started_at": now()}
        atomic_json(state_path, state)
        event(root, "run_started", run_id=run_id, key_sha256=hashed_key, version=current["version"], script_sha256=current["script_sha256"])
        try:
            outcome = execute(script, root, input_data, args.timeout)
        except OSError as exc:
            outcome = {"exit_code":None, "timed_out":False, "elapsed_ms":0, "stderr_bytes":0, "tail":b"", "launch_error":type(exc).__name__}
        lingering = outcome.get("descendants_running", False)
        ok = outcome["exit_code"] == 0 and not outcome["timed_out"] and not lingering
        reason = "timeout" if outcome["timed_out"] else ("launch_error" if outcome.get("launch_error") else ("descendants_running" if lingering else "nonzero_exit"))
        incident = None
        if not ok:
            incident_id = uuid.uuid4().hex
            incident = {"id":incident_id, "run_id":run_id, "key_sha256":hashed_key,
                        "version":current["version"], "script_sha256":current["script_sha256"],
                        "reason":reason, "exit_code":outcome["exit_code"], "at":now(),
                        "stderr_bytes":outcome["stderr_bytes"], "status":"open"}
            if outcome.get("launch_error"):
                incident["launch_error"] = outcome["launch_error"]
            if lingering:
                incident["descendants_running"] = True
                incident["side_effects_uncertain"] = True
            if args.include_stderr:
                incident["stderr_excerpt_redacted_best_effort"] = redact_excerpt(outcome["tail"])
            atomic_json(root / "incidents" / (incident_id + ".json"), incident)
        event(root, "run_finished", run_id=run_id, version=current["version"], success=ok,
              exit_code=outcome["exit_code"], timed_out=outcome["timed_out"], elapsed_ms=outcome["elapsed_ms"],
              descendants_running=lingering, incident_id=incident["id"] if incident else None)
        state.update(status="succeeded" if ok else "failed", finished_at=now(), incident_id=incident["id"] if incident else None)
        atomic_json(state_path, state)
        if incident and args.webhook:
            delivered = notify(args.webhook, {"incident_id":incident["id"], "run_id":run_id, "version":current["version"], "reason":reason})
            event(root, "incident_notification", incident_id=incident["id"], delivered=delivered)
        if incident:
            print("Failed; local incident: " + incident["id"])
            return 1
        print("Succeeded; run: " + run_id)
        return 0


def resolve(root, key, resolution):
    hashed = key_hash(key)
    with lock(root):
        path = root / "runs" / (hashed + ".json")
        state = read_json(path)
        if state.get("status") not in ("failed", "running"):
            raise ValueError("Only a failed or interrupted run may be resolved")
        # This command merely records the operator's attestation. It cannot
        # verify whether a prior execution caused an external side effect.
        state.update(status="cleared", resolved_at=now(), resolution=resolution)
        event(root, "run_resolved", run_id=state["run_id"], key_sha256=hashed, resolution=resolution)
        atomic_json(path, state)
    print("Resolved after operator attestation; a retry may now be submitted")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Trusted local automation runner; not a sandbox")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("activate", "run", "resolve", "status"):
        p = sub.add_parser(name)
        p.add_argument("--workspace", type=Path, required=True)
        if name == "activate":
            p.add_argument("--version", required=True)
        if name == "run":
            p.add_argument("--idempotency-key", required=True)
            p.add_argument("--input", type=Path)
            p.add_argument("--timeout", type=float, default=30)
            p.add_argument("--allow-local-write", action="store_true")
            p.add_argument("--allow-external", action="store_true")
            p.add_argument("--webhook")
            p.add_argument("--allow-webhook", action="store_true")
            p.add_argument("--include-stderr", action="store_true", help="Opt in to best-effort redacted error excerpts; may still contain sensitive data")
        if name == "resolve":
            p.add_argument("--idempotency-key", required=True)
            p.add_argument("--resolution", choices=["confirmed-no-effects"], required=True)
    args = parser.parse_args(argv)
    root = args.workspace.expanduser().resolve()
    try:
        if args.command == "activate":
            activate(root, args.version)
        elif args.command == "run":
            return run(root, args)
        elif args.command == "resolve":
            resolve(root, args.idempotency_key, args.resolution)
        else:
            print(json.dumps(read_json(root / "active.json"), ensure_ascii=False, indent=2))
        return 0
    except (OSError, ValueError, KeyError, UnicodeDecodeError, RecursionError, json.JSONDecodeError) as exc:
        print("Error: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
