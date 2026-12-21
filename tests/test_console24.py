import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from athena import demo, console_data as model, cases


class DemoTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)/"training"
        demo.seed(self.root)

    def test_isolation(self):
        metrics, _ = model.dashboard(self.root)
        self.assertEqual(metrics[0],43)
        days, verdicts = model.trends(self.root)
        self.assertEqual(len(days),14)
        self.assertEqual(sum(v for _,v in verdicts),metrics[0])
        self.assertTrue(metrics[1] and metrics[2])
        self.assertGreater(len(model.records(self.root,"billing.example.org")),1)
        for cid,*_ in model.records(self.root):
            self.assertTrue(model.evidence(self.root,cid)[1]["file"].startswith("DEMO /"))
        with self.assertRaises(FileExistsError):
            demo.seed(self.root)

    def test_simulation(self):
        paths = []
        demo.simulate(self.root,"email",paths.append)
        cid = paths[0].parent.name
        model.review(self.root,cid,("Closed","Demo"))
        self.assertEqual(model.review(self.root,cid)[0],"Closed")
        self.assertEqual(model.dashboard(self.root)[0][0],44)

    @unittest.skipUnless(importlib.util.find_spec("PySide6"),"PySide6 unavailable")
    def test_qt_demo(self):
        os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
        from athena.desktop import Console,QApplication
        app = QApplication.instance() or QApplication(["AthenaTest"])
        with patch.object(cases,"ROOT",self.root.parent/"production"):
            win = Console(None,("email","file"),self.root,demo=True)
            win.show()
            app.processEvents()
            win.grab()
            win.go(1)
            win.scan()
            app.processEvents()
            self.assertTrue(win.cid)
            self.assertEqual(win.details[1].topLevelItemCount(),3)
            win.grab()
            win.close()
            self.assertFalse(cases.ROOT.exists())
