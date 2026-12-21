import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

from athena import console_data as model, history


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cid = "AD-20261221-093000-a01234"
        folder = self.root/self.cid
        folder.mkdir()
        self.report = folder/"demo.json"
        self.report.write_text(json.dumps(dict(case_id=self.cid, file="demo.eml", observations=["review"],
            checks={"links":{"status":"ok","output":"https://example.org/a"}},
            assessment={"verdict":"REVIEW","complete":True})), encoding="utf-8")
        manifest = folder/"case.json"
        manifest.write_text(json.dumps(dict(case_id=self.cid, module="email", result_code=0,
            started_utc="start", finished_utc="end", output_dir=str(folder), artifacts=[str(self.report)],
            sha256={str(self.report):hashlib.sha256(self.report.read_bytes()).hexdigest()})),encoding="utf-8")
        self.assertTrue(history.index(manifest))

    def test_dashboard(self):
        self.assertEqual(model.dashboard(self.root),((1,0,0,1),[("email",1)]))
        self.assertEqual(model.indicators(self.root,"EXAMPLE"),[("host","example.org",1)])
        self.assertEqual(model.records(self.root,"example.org")[0][0],self.cid)
        self.assertFalse(model.records(self.root,"' OR 1=1 --"))
        self.assertFalse(model.records(self.root,state="Closed"))

    def test_review(self):
        before = self.report.read_bytes()
        model.review(self.root,self.cid,("Closed","Demo"))
        history.cli(self.root,["--reindex"])
        self.assertEqual(model.review(self.root,self.cid)[:2],("Closed","Demo"))
        self.assertEqual(model.dashboard(self.root)[0][-1],0)
        self.assertEqual(before,self.report.read_bytes())
        with self.assertRaises(ValueError):
            model.review(self.root,self.cid,("Closed","x"*4001))

    def test_evidence(self):
        self.assertEqual(model.evidence(self.root,self.cid)[1]["file"],"demo.eml")
        self.report.write_text("{}")
        with self.assertRaises(ValueError):
            model.evidence(self.root,self.cid)
        with self.assertRaises(ValueError):
            model.evidence(self.root,"../bad")

    def test_input(self):
        self.assertEqual(model.suggest(self.root),"batch")
        self.assertEqual(model.suggest(self.root/"demo.msg"),"email")
        self.assertEqual(model.arguments("batch",str(self.root),"deep",True)[1:],
                         ["--profile","deep","--recursive"])
        with self.assertRaises(ValueError):
            model.arguments("pdf",str(self.root),"quick",False)

    @unittest.skipUnless(importlib.util.find_spec("PySide6"),"PySide6 unavailable")
    def test_qt(self):
        os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
        from athena.desktop import Console,QApplication
        app = QApplication.instance() or QApplication(["AthenaTest"])
        win = Console(None,("file","email","batch"),self.root)
        win.show()
        app.processEvents()
        self.assertEqual(win.recent.rowCount(),1)
        for i in range(6):
            win.go(i)
            app.processEvents()
        win.find("example.org")
        self.assertEqual(win.listing.rowCount(),1)
        win.open_case(self.cid)
        self.assertEqual(win.cid,self.cid)
        win.state.setCurrentText("Investigating")
        win.note.setPlainText("Local")
        win.save()
        self.assertEqual(model.review(self.root,self.cid)[:2],("Investigating","Local"))
        win.close()
