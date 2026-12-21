"""Local case folders and minimal manifests for Athena runs."""

from contextvars import ContextVar
import os
import hashlib
import json
import secrets
import sqlite3
import sys
from . import history
from datetime import datetime, timezone
from pathlib import Path

active_files = ContextVar("active_files", default=None)


def record(path):
    files = active_files.get()
    if files is not None:
        files.append(str(path.absolute()))


def digest_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def assess(data):
    checks = data["checks"]
    rows = [r for r in checks.values() if r["status"] != "not_applicable"]
    done = sum(r.get("complete", r["status"] in {"ok", "review", "warning", "detected"})
               and not r.get("truncated") for r in rows)
    omitted = data.get("omitted", 0)
    detected = any(r["status"] == "detected" for r in rows)
    review = any(r["status"] in {"review", "warning"} or r.get("findings") or
                 r.get("observations") for r in rows)
    if "profile" not in data:
        review |= any(not s.startswith(("No alert", "No match", "Authentication headers"))
                      for s in data.get("observations", []))
    total = len(rows) + omitted
    complete = bool(total) and done == total
    verdict = "DETECTED" if detected else "REVIEW" if review else "NO ALERT" if complete else "UNRESOLVED"
    unit = "files" if "profile" in data else "checks"
    line = f"{verdict} | {'COMPLETE' if complete else 'INCOMPLETE'} | {done}/{total} {unit}"
    data["assessment"] = dict(verdict=verdict, complete=complete, completed=done, total=total,
                              unit=unit, omitted=omitted, summary=line)
    data["observations"] = [line] + [s for s in data.get("observations", [])
                                      if not s.startswith("No alert") or verdict == "NO ALERT"]


def write_results(path, data):
    if "checks" in data:
        history.enrich(data)
        assess(data)
    if os.environ.get("ATHENA_CASE_ID"):
        data["case_id"] = os.environ["ATHENA_CASE_ID"]
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    record(path)


ROOT = Path.home() / "AthenaDefense" / "cases"


def create_case(module, root=ROOT):
    now = datetime.now(timezone.utc)
    case_id = now.strftime("AD-%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    case_dir = root / case_id
    case_dir.mkdir(parents=True, mode=0o700)
    return case_id, case_dir


def save_manifest(case_id, case_dir, module, started, output_dir, result_code):
    artifacts = list(active_files.get() or ())
    data = {"case_id": case_id, "module": module, "started_utc": started,
            "finished_utc": datetime.now(timezone.utc).isoformat(),
            "result_code": result_code, "output_dir": str(output_dir), "artifacts": artifacts}
    data["sha256"] = {name: digest_file(Path(name)) for name in artifacts}
    manifest = case_dir / "case.json"
    manifest.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.chmod(manifest, 0o600)
    if not result_code:
        try:
            if not history.index(manifest):
                print("Case not indexed. Check integrity and report size.", file=sys.stderr)
        except (sqlite3.Error, OSError, ValueError, KeyError, TypeError) as exc:
            print(f"History unavailable: {exc}", file=sys.stderr)
    return manifest


def list_cases(root=ROOT):
    if not root.is_dir():
        print("No cases yet.")
        return 0
    cases = sorted((p for p in root.iterdir() if p.is_dir()), reverse=True)
    if not cases:
        print("No cases yet.")
        return 0
    print(f"Athena cases in {root}\n")
    for case_dir in cases[:50]:
        manifest = case_dir / "case.json"
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
            print(f"{data['case_id']}  {data['module']:8}  exit={data['result_code']}  {data['output_dir']}")
        except (OSError, ValueError, KeyError):
            print(f"{case_dir.name}  (incomplete)")
    return 0

