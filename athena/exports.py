"""Local exports. No outbound integrations."""
import csv
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import tempfile

from . import console_data as model, history


def save(path, payload):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(payload)
            out.flush()
            os.fsync(out.fileno())
        except OSError:
            out.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp,path)
    finally:
        tmp.unlink(missing_ok=True)


def safe(value):
    text = str(value)
    return "'"+text if text.lstrip().startswith(("=","+","-","@")) or text.startswith(("\r","\n","\t")) else text


def iocs(root, query, fmt, demo):
    rows = model.indicators(root,query,limit=-1)
    source = "DEMO" if demo else "LOCAL"
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if fmt == "json":
        return json.dumps(dict(source=source, generated_utc=stamp, indicators=[
            dict(kind=k,value=v,cases=n) for k,v,n in rows]),indent=2).encode()
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(["source","generated_utc","kind","value","cases"])
    for kind,value,count in rows:
        writer.writerow([source,stamp,safe(kind),safe(value),count])
    return buf.getvalue().encode("utf-8-sig")


def monthly(root,month):
    with history.database(root) as db:
        model.prepare(db)
        return db.execute("""SELECT module,count(*),sum(verdict='DETECTED'),sum(verdict='REVIEW'),
            sum(complete=0),sum(coalesce(state,'Open')!='Closed'),
            sum(coalesce(owner,'')='' AND coalesce(state,'Open')!='Closed')
            FROM cases LEFT JOIN reviews USING(id) LEFT JOIN assignments USING(id)
            WHERE substr(id,4,6)=? GROUP BY module ORDER BY 2 DESC,1""",(month,)).fetchall()


def report(root,month,demo):
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.colors import HexColor
    title = datetime.strptime(month,"%Y%m").strftime("%B %Y")
    rows = monthly(root,month)
    buf = io.BytesIO()
    c = Canvas(buf,pagesize=A4)
    c.setTitle("Athena Defense | "+title)
    def box(x,y,w,h,color):
        c.setFillColor(HexColor(color))
        c.rect(x,y,w,h,fill=1,stroke=0)
    def line(x,y,text,size=10,color="#172940",bold=False):
        c.setFillColor(HexColor(color))
        c.setFont("Helvetica-Bold" if bold else "Helvetica",size)
        c.drawString(x,y,str(text))
    box(0,700,596,142,"#101a2d")
    line(38,799,"ATHENA   /   DEFENSE     +     2.5",12,"#8edbff",True)
    line(38,753,"Monthly case review",26,"#ffffff",True)
    line(38,724,title+"    /    UTC",12,"#bfdbf6")
    line(380,799,"DEMO  /  SYNTHETIC" if demo else "INTERNAL  /  LOCAL",10,"#ffc971",True)
    totals = [sum(r[i] for r in rows) for i in range(1,7)]
    for i,(name,count) in enumerate(zip(("Cases","Detected","Incomplete","Open work"),
                                        (totals[0],totals[1],totals[3],totals[4]))):
        x=38+132*i
        box(x,606,122,66,"#edf4fb")
        line(x+10,652,name,10)
        line(x+10,618,count,21,"#174d80",True)
    line(38,568,"Cases by module",15,bold=True)
    for i,row in enumerate([("Module","Cases","Detected","Review","Incomplete","Open","Unassigned"),*rows,("TOTAL",*totals)]):
        y=529-i*29
        if not i or i==len(rows)+1:
            box(38,y-9,520,27,"#dcebf7")
        for x,value in zip((46,135,190,258,319,405,463),row):
            line(x,y,str(value)[:15],9,bold=(i==0 or i==len(rows)+1))
    line(38,232,"Follow-up",14,bold=True)
    line(38,208,f"Open work without an owner: {totals[5]}. Cases requiring a coverage check: {totals[3]}.")
    line(38,173,"Scope",11,bold=True)
    line(38,153,"Indexed cases created in the selected UTC month. Status and assignment reflect the export date.",9)
    line(38,137,"Detections are scanner alerts. Coverage may overlap any verdict. Unassigned counts open work only.",9)
    line(38,121,"A completed check does not establish safety. No case notes or source filenames are included.",9)
    line(38,49,"Generated "+datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),9)
    c.save()
    return buf.getvalue()
