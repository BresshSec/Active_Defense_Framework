import csv
import os
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

from athena import demo, console_data as model, exports, history


class TeamTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)/"cases"
        demo.seed(self.root)

    def test_scopes(self):
        totals,_ = model.dashboard(self.root)
        for i,n in enumerate(totals):
            self.assertEqual(len(model.records(self.root,scope=i)),n)
        self.assertTrue(model.records(self.root,"invoice.eml"))
        self.assertTrue(model.records(self.root,"Bianchi"))

    def test_conflict(self):
        cid = model.records(self.root)[0][0]
        stamp = model.review(self.root,cid)[2]
        model.review(self.root,cid,("Closed","OK"),"Andrea",stamp,actor="Tester")
        with self.assertRaises(ValueError):
            model.review(self.root,cid,("Open","Overwrite"),"Bob",stamp)
        self.assertEqual(model.assignment(self.root,cid),"Andrea")
        self.assertEqual(model.timeline(self.root,cid)[0][1:],("Tester","Closed","Andrea",1))
        history.cli(self.root,["--reindex"])
        self.assertEqual(model.assignment(self.root,cid),"Andrea")
        self.assertEqual(model.review(self.root,cid)[:2],("Closed","OK"))

    def test_exports(self):
        raw = exports.iocs(self.root,"billing","csv",True)
        rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["source"],"DEMO")
        self.assertEqual(rows[0]["value"],"billing.example.org")
        self.assertEqual(exports.safe(" =test"),"' =test")
        obj = json.loads(exports.iocs(self.root,"billing","json",True))
        self.assertEqual(obj["indicators"][0]["cases"],int(rows[0]["cases"]))
        month = model.records(self.root)[0][0][3:9]
        self.assertEqual(sum(r[1] for r in exports.monthly(self.root,month)),len(model.records(self.root,month=month)))
        path = self.root.parent/"summary.pdf"
        exports.save(path,exports.report(self.root,month,True))
        self.assertTrue(path.read_bytes().startswith(b"%PDF"))

    @unittest.skipUnless(importlib.util.find_spec("PySide6"),"PySide6 unavailable")
    def test_dashboard_filter(self):
        os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
        from athena.desktop import Console,QApplication
        app = QApplication.instance() or QApplication(["AthenaTest"])
        win = Console(None,("email","file"),self.root,demo=True)
        win.show()
        app.processEvents()
        win.metrics[1].parentWidget().click()
        self.assertEqual(win.listing.rowCount(),4)
        win.open_case(win.listing.item(0,0).text())
        win.owner.setText("Demo analyst")
        win.save()
        self.assertEqual(model.assignment(self.root,win.cid),"Demo analyst")
        win.close()
