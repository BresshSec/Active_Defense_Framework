"""Local, rebuildable index. Only structured indicators and case metadata."""
from contextlib import contextmanager, closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from urllib.parse import urlsplit

URL = re.compile(r'https?://[^\s<>"\']{1,2048}', re.I)
SHA = re.compile(r"[a-f0-9]{64}")


def enrich(data):
    keys, reasons = set(), {}
    def add_hash(value):
        if value and SHA.fullmatch(value):
            keys.add(("sha256", value))

    def visit(label, row):
        add_hash(row.get("sha256"))
        for item in row.get("items", []):
            add_hash(item.get("sha256"))
        if row.get("status") == "detected":
            reasons["Scanner alert"] = 90
        if row.get("reply_mismatch"):
            reasons["Reply address mismatch"] = 10
        if label == "visual" and row.get("findings"):
            reasons["Barcode present"] = 5
        if label == "yara" and row.get("matches"):
            reasons["YARA match"] = 25
        if label == "pe" and row.get("findings"):
            reasons["PE section anomaly"] = 20
        if label == "content_tree":
            for finding in row.get("findings", []):
                if finding.endswith("Visible and actual link hosts differ"):
                    reasons["Link host mismatch"] = 25
                if finding.endswith("Executable or script"):
                    reasons["Executable content"] = 15
                if finding.endswith("Office macro project"):
                    reasons["Office macro project"] = 10
                if "Literal PDF marker /" in finding:
                    reasons["PDF marker"] = 10
        if label in {"links", "urls", "visual", "pdftotext"}:
            for match in URL.finditer(row.get("output", "")[:100000]):
                try:
                    host = (urlsplit(match.group()).hostname or "").rstrip(".").encode("idna").decode().lower()
                    if host and len(host) <= 253 and re.fullmatch("[a-z0-9.:-]+", host):
                        keys.add(("host", host))
                except (ValueError, UnicodeError):
                    continue
        for name, child in row.get("checks", {}).items():
            visit(name, child)

    if "profile" not in data and not data.get("directory"):
        add_hash(data.get("sha256"))
    for name, result in data["checks"].items():
        if "profile" in data:
            visit("", result)
        else:
            visit(name, result)
    data["indicators"] = sorted(keys)
    score = min(100, sum(reasons.values()))
    data["priority"] = {"score": score, "reasons": reasons, "model": "triage-1"}
    if reasons:
        data.setdefault("observations", []).insert(0, f"Triage priority {score}/100 (heuristic): " +
            ", ".join(f"{key} +{value}" for key, value in reasons.items()))


@contextmanager
def database(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    file = root / "index.sqlite3"
    fd = os.open(file, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.close(fd)
    with closing(sqlite3.connect(file, timeout=3)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, module TEXT, verdict TEXT, score INTEGER, complete INTEGER)")
        db.execute("CREATE TABLE IF NOT EXISTS iocs(id TEXT, kind TEXT, value TEXT, PRIMARY KEY(id,kind,value))")
        db.execute("CREATE INDEX IF NOT EXISTS lookup ON iocs(value,id)")
        db.execute("CREATE TABLE IF NOT EXISTS subjects(id TEXT PRIMARY KEY, filename TEXT)")
        yield db


def index(manifest):
    meta = json.loads(manifest.read_text(encoding="utf-8"))
    cid = meta["case_id"]
    if cid != manifest.parent.name or meta["result_code"]:
        return False
    for name in meta["artifacts"]:
        path = Path(name)
        if path.suffix != ".json" or path.name == "case.json":
            continue
        if path.is_symlink() or path.parent.resolve() != Path(meta["output_dir"]).resolve():
            continue
        if path.stat().st_size > 64*1024*1024:
            continue
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != meta.get("sha256", {}).get(name):
            continue
        data = json.loads(raw)
        if data.get("case_id") != cid:
            continue
        if "indicators" not in data or "priority" not in data:
            enrich(data)
        assessment = data.get("assessment", {})
        with database(manifest.parent.parent) as db:
            db.execute("INSERT OR REPLACE INTO cases VALUES(?,?,?,?,?)",
                       (cid, meta["module"], assessment.get("verdict", "UNKNOWN"),
                        data["priority"]["score"], assessment.get("complete", False)))
            filename = str(data.get("file","")).replace(chr(92),"/").split("/")[-1][:255]
            db.execute("INSERT OR REPLACE INTO subjects VALUES(?,?)",(cid,filename))
            db.execute("DELETE FROM iocs WHERE id=?", (cid,))
            db.executemany("INSERT INTO iocs VALUES(?,?,?)",
                           ((cid, kind, value) for kind, value in data["indicators"]))
        return True
    return False


def search(root, query=""):
    query = query.strip().lower()
    with database(root) as db:
        return db.execute("""SELECT id,module,verdict,score,complete FROM cases
            WHERE ?='' OR lower(id)=? OR id IN (SELECT id FROM iocs WHERE value=?)
            ORDER BY id DESC LIMIT 100""", (query, query, query)).fetchall()


def related(root, cid):
    with database(root) as db:
        return db.execute("""SELECT b.id, count(*) FROM iocs a JOIN iocs b
            ON a.value=b.value AND a.kind=b.kind WHERE a.id=? AND b.id<>?
            GROUP BY b.id ORDER BY count(*) DESC,b.id DESC LIMIT 10""", (cid, cid)).fetchall()


def cli(root, argv):
    if argv == ["--reindex"]:
        ok = skipped = 0
        with database(root) as db:
            db.execute("DELETE FROM iocs")
            db.execute("DELETE FROM cases")
            db.execute("DELETE FROM subjects")
        for manifest in root.glob("AD-*/case.json"):
            try:
                if index(manifest):
                    ok += 1
                    continue
            except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
                pass
            skipped += 1
        print(f"Indexed {ok}, skipped {skipped}")
        return 0
    for cid, module, verdict, score, complete in search(root, " ".join(argv)):
        print(cid, module, verdict, score, "complete" if complete else "incomplete")
        if argv:
            for other, count in related(root, cid):
                print("  shared indicators:", count, other)
    return 0
