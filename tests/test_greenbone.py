import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

from athena import greenbone as gb, console_data


class GreenboneTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_isolation_and_duplicates(self):
        digest,added = gb.ingest(self.root,gb.DEMO,"one.csv")
        self.assertTrue(added)
        self.assertEqual(gb.ingest(self.root,gb.DEMO,"copy.csv"),(digest,False))
        self.assertEqual(len(gb.reports(self.root)),1)
        self.assertEqual(console_data.dashboard(self.root)[0],(0,0,0,0))
        self.assertEqual(gb.results(self.root,digest)[0],(5,3,1,1))
        self.assertEqual(gb.results(self.root,digest,"MAIL.example","High")[0],(1,1,0,1))
        self.assertEqual(gb.detail(self.root,digest,1)[1],"High")

    def test_localized(self):
        data = '\ufeffIP;NVT Name;CVSS;Solution;CVEs\r\n192.0.2.1;Example;7,5;"Line 1;\nLine 2";CVE-2000-0000'
        digest,_ = gb.ingest(self.root,data.encode(),"example.csv")
        counts,rows = gb.results(self.root,digest,"cve-2000")
        self.assertEqual(counts[3],1)
        self.assertEqual(rows[0][2],7.5)
        self.assertIn("Line 2",gb.detail(self.root,digest,1)[3])

    def test_bands(self):
        for score,band in zip(("10","7","4","0.1","0",""),gb.LEVELS):
            self.assertEqual(gb.classify(score,"")[1],band)
        self.assertEqual(gb.classify("","High"),(None,"High"))

    def test_bad_rows(self):
        for raw in (b"",b"IP,NVT Name,CVSS\n",gb.DEMO+b"extra",gb.DEMO+b"x,,,,11,,x,,\n",
                    b"IP,Other\nx,y",b"IP,IP,NVT Name,CVSS\nx,x,y,0"):
            with self.assertRaises(ValueError):
                gb.ingest(self.root,raw,"bad.csv")
        self.assertEqual(gb.reports(self.root),[])

    def test_snapshot_pages(self):
        digest,_ = gb.ingest(self.root,b"IP,Name,Severity\n"+b"example,Training,High\n"*104,"training.csv")
        self.assertEqual(len(gb.results(self.root,digest)[1]),100)
        self.assertEqual(len(gb.results(self.root,digest,offset=100)[1]),4)

    @unittest.skipUnless(importlib.util.find_spec("PySide6"),"Qt unavailable")
    def test_page(self):
        os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
        from athena.desktop import Console,QApplication
        app = QApplication.instance() or QApplication(["AthenaTest"])
        win = Console(None,("email","file"),self.root,demo=True)
        win.go(6)
        app.processEvents()
        self.assertFalse(win.import_btn.isEnabled())
        self.assertEqual(win.gb_table.rowCount(),5)
        win.gb_band.setCurrentText("Critical")
        self.assertEqual(win.gb_table.rowCount(),1)
        win.gb_table.setCurrentCell(0,0)
        self.assertIn("vendor update",win.gb_text.toPlainText())
        win.close()
