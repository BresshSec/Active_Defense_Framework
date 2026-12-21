"""Read the local evidence index; keep analyst decisions separate from evidence."""
from datetime import datetime, timezone
import getpass
import hashlib
import json
from pathlib import Path
import re

from . import history

STATES = ("Open", "Investigating", "Closed")


def prepare(db):
    db.execute("""CREATE TABLE IF NOT EXISTS assignments(
        id TEXT PRIMARY KEY, owner TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS events(
        seq INTEGER PRIMARY KEY, id TEXT NOT NULL, stamp TEXT, actor TEXT,
        state TEXT, owner TEXT, note_changed INTEGER)""")
    db.execute("CREATE INDEX IF NOT EXISTS case_events ON events(id,seq)")
    db.execute("""CREATE TABLE IF NOT EXISTS reviews(
        id TEXT PRIMARY KEY, state TEXT NOT NULL, note TEXT NOT NULL, updated TEXT NOT NULL)""")


def dashboard(root):
    with history.database(root) as db:
        prepare(db)
        metrics = db.execute("""SELECT count(*), coalesce(sum(verdict='DETECTED'),0),
            coalesce(sum(complete=0),0), coalesce(sum(coalesce(state,'Open')!='Closed'),0)
            FROM cases LEFT JOIN reviews USING(id)""").fetchone()
        counts = db.execute("SELECT module,count(*) FROM cases GROUP BY module ORDER BY 2 DESC,1").fetchall()
        return metrics, counts


def records(root, query="", state="", limit=200, scope=0, month=""):
    query = query.strip().lower()
    with history.database(root) as db:
        prepare(db)
        return db.execute("""SELECT id,module,verdict,score,complete,coalesce(state,'Open'),
            coalesce(filename,''),coalesce(owner,'')
            FROM cases LEFT JOIN reviews USING(id) LEFT JOIN subjects USING(id)
            LEFT JOIN assignments USING(id)
            WHERE (?='' OR coalesce(state,'Open')=?)
            AND (?='' OR substr(id,4,6)=?)
            AND CASE ? WHEN 1 THEN verdict='DETECTED' WHEN 2 THEN complete=0
                WHEN 3 THEN coalesce(state,'Open')!='Closed' ELSE 1 END
            AND (?='' OR instr(lower(id),?) OR lower(module)=? OR lower(verdict)=?
            OR instr(lower(filename),?) OR instr(lower(owner),?)
            OR id IN (SELECT id FROM iocs WHERE value=?))
            ORDER BY id DESC LIMIT ?""", (state,state,month,month,scope,*([query]*7),limit)).fetchall()


def indicators(root, query="", limit=300):
    with history.database(root) as db:
        return db.execute("""SELECT kind,value,count(*) FROM iocs WHERE instr(value,?)
            GROUP BY kind,value ORDER BY count(*) DESC,value LIMIT ?""",
            (query.strip().lower(),limit)).fetchall()


def assignment(root,cid):
    with history.database(root) as db:
        prepare(db)
        return (db.execute("SELECT owner FROM assignments WHERE id=?",(cid,)).fetchone() or ("",))[0]


def timeline(root,cid):
    with history.database(root) as db:
        prepare(db)
        return db.execute("""SELECT stamp,actor,state,owner,note_changed FROM events
            WHERE id=? ORDER BY seq DESC LIMIT 100""",(cid,)).fetchall()


def review(root, cid, change=None, owner=None, expected=None, actor=None):
    with history.database(root) as db:
        prepare(db)
        if change is not None:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT note,updated FROM reviews WHERE id=?", (cid,)).fetchone() or ("","")
            if expected is not None and old[1]!=expected:
                raise ValueError("Review changed in another window. Copy your notes and refresh.")
            if owner is None:
                owner = (db.execute("SELECT owner FROM assignments WHERE id=?", (cid,)).fetchone() or ("",))[0]
            owner = owner.strip()
            if len(owner)>64 or (owner and not owner.isprintable()):
                raise ValueError("Invalid analyst name")
            state, note = change
            if state not in STATES or len(note) > 4000:
                raise ValueError("Invalid status or note longer than 4000 characters")
            if not db.execute("SELECT 1 FROM cases WHERE id=?", (cid,)).fetchone():
                raise ValueError("Case is not indexed")
            stamp = datetime.now(timezone.utc).isoformat(timespec="microseconds")
            db.execute("INSERT OR REPLACE INTO reviews VALUES(?,?,?,?)",(cid,state,note,stamp))
            db.execute("INSERT OR REPLACE INTO assignments VALUES(?,?)",(cid,owner))
            db.execute("INSERT INTO events(id,stamp,actor,state,owner,note_changed) VALUES(?,?,?,?,?,?)",
                       (cid,stamp,actor or getpass.getuser(),state,owner,int(old[0]!=note)))
        return db.execute("SELECT state,note,updated FROM reviews WHERE id=?", (cid,)).fetchone() or ("Open","","")


def evidence(root, cid):
    if not re.fullmatch(r"AD-\d{8}-\d{6}-[0-9a-f]{6}", cid):
        raise ValueError("Invalid case ID")
    folder = root / cid
    manifest = folder / "case.json"
    if folder.is_symlink() or manifest.is_symlink():
        raise ValueError("Unexpected symbolic link")
    meta = json.loads(manifest.read_text(encoding="utf-8"))
    if meta["case_id"] != cid:
        raise ValueError("Case ID mismatch")
    reports = {}
    for name in meta["artifacts"]:
        path = Path(name)
        if path.parent != folder or path.suffix not in (".pdf", ".json"):
            continue
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 64*1024**2:
            raise ValueError("Missing or unsupported artifact")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != meta.get("sha256", {}).get(name):
            raise ValueError("Artifact integrity mismatch")
        if path.suffix == ".json":
            reports["json"] = json.loads(raw)
        else:
            reports["pdf"] = path
    if "json" not in reports:
        raise ValueError("No local JSON. Inspect custom output separately.")
    data = reports["json"]
    if data["case_id"] != cid:
        raise ValueError("Evidence ID mismatch")
    return meta, data, reports.get("pdf")


def arguments(module, source, profile, recursive):
    path = Path(source).expanduser()
    if not source or not (path.is_dir() if module == "batch" else path.is_file()):
        raise ValueError("Select a folder for Batch or a regular file for other modules.")
    args = [str(path.resolve())]
    if module == "batch":
        return args + ["--profile", profile] + (["--recursive"] if recursive else [])
    return args if module == "yara" else args + ["--checks", "all"]


def suggest(path):
    if path.is_dir():
        return "batch"
    ext = path.suffix.lower()
    if ext in {".doc", ".docm", ".docx", ".xls", ".xlsm", ".xlsx", ".ppt", ".pptm", ".pptx", ".rtf"}:
        return "office"
    return {".eml":"email", ".msg":"email", ".zip":"archive", ".pdf":"pdf"}.get(ext,"file")

def trends(root, today=None):
    from datetime import timedelta
    today = today or datetime.now(timezone.utc).date()
    days = [today - timedelta(days=i) for i in reversed(range(14))]
    with history.database(root) as db:
        volume = dict(db.execute("""SELECT substr(id,4,8),count(*) FROM cases
            WHERE id>=? GROUP BY 1""", ("AD-"+days[0].strftime("%Y%m%d"),)))
        verdicts = db.execute("SELECT verdict,count(*) FROM cases GROUP BY verdict ORDER BY 2 DESC,1").fetchall()
    return [(day.strftime("%d/%m"),volume.get(day.strftime("%Y%m%d"),0)) for day in days], verdicts
