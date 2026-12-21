"""Synthetic evidence for a disposable, local presentation workspace."""
from datetime import datetime, timezone, timedelta
from pathlib import Path
import hashlib
import json
import secrets

from . import history, console_data

SAMPLES = (
    ("email","invoice.eml","REVIEW",35,"Displayed link and destination differ","billing.example.org"),
    ("file","catalog.png","NO ALERT",0,"No weighted signals",""),
    ("pdf","delivery.pdf","REVIEW",10,"Automatic document action marker","billing.example.org"),
    ("office","budget.xlsx","NO ALERT",0,"No external relationship observed",""),
    ("archive","documents.zip","UNRESOLVED",0,"Password-protected member skipped",""),
    ("email","notice.msg","DETECTED",90,"Simulated scanner alert","mail.example.net"),
    ("batch","intake","NO ALERT",0,"Three sample files reviewed",""),
    ("yara","sample.bin","REVIEW",25,"Synthetic rule match",""),
    ("email","itinerary.eml","NO ALERT",0,"No weighted signals","travel.example.org"),
    ("pdf","invoice.pdf","REVIEW",10,"Embedded document marker","billing.example.org"),
    ("file","update.exe","REVIEW",20,"Unusual section permissions",""),
    ("office","minutes.docx","NO ALERT",0,"No weighted signals",""),
)


def create(root, sample, when):
    module,name,verdict,score,reason,host = sample
    cid = when.strftime("AD-%Y%m%d-%H%M%S-")+secrets.token_hex(3)
    folder = root/cid
    folder.mkdir(mode=0o700)
    path = folder/"demo.json"
    complete = verdict != "UNRESOLVED"
    status = {"NO ALERT":"ok","DETECTED":"detected","REVIEW":"review","UNRESOLVED":"incomplete"}[verdict]
    indicators = [["sha256",hashlib.sha256(("demo:"+name).encode()).hexdigest()]]
    if host:
        indicators.append(["host",host])
    data = dict(case_id=cid,file="DEMO / "+name,assessment=dict(verdict=verdict,complete=complete),
                observations=["Synthetic training case",verdict,reason],
                priority=dict(score=score,reasons={reason:score} if score else {}),
                indicators=indicators,checks={
                    "Inventory":dict(status="ok",output="Simulated input: "+name),
                    "Static triage":dict(status=status,output=reason),
                    "Indicators":dict(status="ok",output=host or "No external host")})
    path.write_text(json.dumps(data),encoding="utf-8")
    manifest = folder/"case.json"
    meta = dict(case_id=cid,module=module,result_code=0,artifacts=[str(path)],output_dir=str(folder),
                started_utc=(when-timedelta(seconds=8)).isoformat(timespec="seconds"),
                finished_utc=when.isoformat(timespec="seconds"),
                sha256={str(path):hashlib.sha256(path.read_bytes()).hexdigest()})
    manifest.write_text(json.dumps(meta),encoding="utf-8")
    if not history.index(manifest):
        raise ValueError("Demo index unavailable")
    return manifest


def seed(root):
    root.mkdir(mode=0o700,parents=True,exist_ok=False)
    now = datetime.now(timezone.utc)
    i = 0
    for age,count in enumerate((3,5,2,6,3,1,0,4,3,6,2,5,1,2)):
        for slot in range(count):
            stamp = now-timedelta(days=age)
            stamp = stamp.replace(hour=stamp.hour if not age else 15,minute=stamp.minute if not age else 30)
            stamp = stamp-timedelta(seconds=slot*9)
            sample = SAMPLES[i%len(SAMPLES)]
            manifest = create(root,sample,stamp)
            if i>=6 and i%4:
                console_data.review(root,manifest.parent.name,("Closed","Synthetic review completed"),actor="Demo")
            elif sample[2]=="DETECTED":
                console_data.review(root,manifest.parent.name,("Investigating","Training exercise"),actor="Demo")
            if not console_data.assignment(root,manifest.parent.name):
                cid = manifest.parent.name
                state,note,_ = console_data.review(root,cid)
                console_data.review(root,cid,(state,note),owner=("A. Rossi","M. Bianchi","L. Verdi","")[i%4],actor="Demo")
            i += 1


def simulate(root, module, callback):
    sample = next(s for s in SAMPLES if s[0]==module)
    callback(create(root,sample,datetime.now(timezone.utc)))
    return 0
