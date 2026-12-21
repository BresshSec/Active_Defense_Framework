"""Offline Greenbone CSV Results snapshots. Never contacts scanners or listed hosts."""
import csv
from datetime import datetime, timezone
import hashlib
import io
import re
from . import history

MAX_BYTES = 16 * 1024 * 1024
MAX_ROWS = 25000
LEVELS = ("Critical", "High", "Medium", "Low", "Info", "Unknown")
DEMO = b"""IP,Hostname,Port,Port Protocol,CVSS,Severity,NVT Name,CVEs,Solution
192.0.2.10,app.example.org,443,tcp,9.1,High,Training application update,,Review vendor update
192.0.2.12,mail.example.org,25,tcp,7.5,High,Training service update,,Check maintenance window
192.0.2.12,mail.example.org,443,tcp,5.3,Medium,Training certificate review,,Verify certificate settings
192.0.2.14,files.example.org,445,tcp,3.1,Low,Training policy review,,Review baseline
192.0.2.14,files.example.org,,,0.0,Log,Training system inventory,,No action
"""


def classify(value, label):
    text = value.strip().replace(",",".")
    if text.lower() not in ("","n/a","na","unknown","-","-1","-1.0"):
        if not re.fullmatch(r"\d{1,2}(?:\.\d+)?",text) or float(text)>10:
            raise ValueError("Invalid CVSS score")
        score = float(text)
        level = ("Critical" if score>=9 else "High" if score>=7 else
                 "Medium" if score>=4 else "Low" if score>0 else "Info")
        return score, level
    fallback = label.strip().title()
    if fallback in ("Log","Information","Informational"):
        fallback = "Info"
    return None, fallback if fallback in LEVELS else "Unknown"


def parse(raw):
    if not raw or len(raw)>MAX_BYTES or b"\0" in raw:
        raise ValueError("Expected a UTF-8 CSV Results file up to 16 MiB")
    text = raw.decode("utf-8-sig")
    first = text.split("\n",1)[0]
    delim = ";" if first.count(";")>first.count(",") else ","
    reader = csv.reader(io.StringIO(text,newline=""),delimiter=delim,strict=True)
    try:
        headers = [x.strip().casefold() for x in next(reader)]
        if len(set(headers))!=len(headers):
            raise ValueError("Duplicate CSV heading")
        def column(*names):
            return next((headers.index(n) for n in names if n in headers),None)
        ip,host = column("ip","host","ip address"),column("hostname","host name")
        title = column("nvt name","vt name","name")
        score = column("cvss","cvss score","cvss base","cvss base score")
        level = column("severity","threat")
        port,proto = column("port"),column("port protocol","protocol")
        cves = column("cves","cve","cve ids")
        solution = column("solution","remediation")
        if title is None or ip is host is None or score is level is None:
            raise ValueError("Expected host, NVT Name and CVSS or Severity columns")
        rows = []
        for record in reader:
            if not record or not any(x.strip() for x in record):
                continue
            if len(rows)>=MAX_ROWS:
                raise ValueError("Report exceeds 25,000 rows")
            if len(record)!=len(headers):
                raise ValueError(f"CSV field count at line {reader.line_num}")
            def get(i):
                return record[i].strip() if i is not None else ""
            address = get(ip) or get(host)
            if not address or not get(title):
                raise ValueError(f"Missing host or NVT at line {reader.line_num}")
            raw_score,raw_level = get(score),get(level)
            if not raw_score and re.fullmatch(r"\d+(?:[.,]\d+)?",raw_level):
                raw_score = raw_level
            try:
                points,band = classify(raw_score,raw_level)
            except ValueError as exc:
                raise ValueError(f"{exc} at line {reader.line_num}") from exc
            fields = (address,get(host),"/".join(x for x in (get(port),get(proto)) if x),
                      get(title),get(cves),get(solution),raw_level)
            if any(len(x)>n for x,n in zip(fields,(255,255,100,1024,8192,32768,100))):
                raise ValueError(f"Field too long at line {reader.line_num}")
            rows.append((points,band,*fields))
    except (csv.Error,StopIteration) as exc:
        raise ValueError("Malformed CSV Results report") from exc
    if not rows:
        raise ValueError("No rows in report. Existing snapshots unchanged.")
    return rows


def prepare(db):
    db.execute("""CREATE TABLE IF NOT EXISTS gb_reports(
        digest TEXT PRIMARY KEY, imported TEXT, name TEXT, total INTEGER)""")
    db.execute("""CREATE TABLE IF NOT EXISTS gb_rows(
        digest TEXT, number INTEGER, score REAL, band TEXT, address TEXT, hostname TEXT,
        port TEXT, title TEXT, cves TEXT, solution TEXT, original TEXT,
        PRIMARY KEY(digest,number))""")


def ingest(root,raw,name):
    digest = hashlib.sha256(raw).hexdigest()
    rows = parse(raw)
    with history.database(root) as db:
        prepare(db)
        changed = db.execute("INSERT OR IGNORE INTO gb_reports VALUES(?,?,?,?)",
            (digest,datetime.now(timezone.utc).isoformat(),name,len(rows))).rowcount
        if changed:
            db.executemany("INSERT INTO gb_rows VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                ((digest,i,*row) for i,row in enumerate(rows,1)))
    return digest,bool(changed)


def reports(root):
    with history.database(root) as db:
        prepare(db)
        return db.execute("SELECT digest,imported,name,total FROM gb_reports ORDER BY imported DESC").fetchall()


def results(root,digest,query="",band="",offset=0):
    where = """ WHERE digest=? AND (?='' OR band=?) AND
        (?='' OR instr(lower(address),?) OR instr(lower(hostname),?) OR
        instr(lower(title),?) OR instr(lower(cves),?) OR instr(lower(port),?))"""
    args = (digest,band,band,*([query.strip().lower()]*6))
    with history.database(root) as db:
        prepare(db)
        counts = db.execute("""SELECT count(*),count(DISTINCT address),
            coalesce(sum(band='Critical'),0),coalesce(sum(band='High'),0) FROM gb_rows"""+where,args).fetchone()
        rows = db.execute("""SELECT number,band,score,address,hostname,port,title,cves FROM gb_rows"""+where+
            " ORDER BY score DESC,number LIMIT 100 OFFSET ?",(*args,offset)).fetchall()
        return counts,rows


def detail(root,digest,number):
    with history.database(root) as db:
        return db.execute("SELECT title,original,cves,solution FROM gb_rows WHERE digest=? AND number=?",
                          (digest,number)).fetchone()
