from email.message import EmailMessage
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from athena import inspection, cases
from athena.modules import office_defense, pdf_defense


def package(name, content):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr(name, content)
    return buf.getvalue()


class InspectionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "sample.txt"

    def test_mail_tree(self):
        msg = EmailMessage()
        msg["Subject"] = "Example"
        msg.set_content('<a href="https://example.org/">https://example.com/</a>', subtype="html")
        msg.add_attachment(package("note.txt", b"%PDF-1.4"), maintype="application",
                           subtype="zip", filename="example.zip")
        self.path.write_bytes(msg.as_bytes())
        report = inspection.inspect(self.path, "email")
        self.assertEqual(report["status"], "review", report)
        self.assertEqual(len(report["items"]), 3)
        self.assertIn("hosts differ", report["output"])
        self.assertIn("PDF signature", report["output"])

    def test_limits(self):
        for tree in (inspection.Tree(limit=1), inspection.Tree(depth=0), inspection.Tree(budget=1)):
            tree.visit("data.zip", package("text", b"sample"))
            self.assertEqual(tree.report()["status"], "incomplete")

    def test_malformed(self):
        self.path.write_bytes(b"PK123")
        self.assertEqual(inspection.inspect(self.path, "archive")["status"], "incomplete")

    def test_signature(self):
        self.path.write_bytes(b"%PDF-1.7")
        self.assertEqual(inspection.route(self.path), (".pdf", True))

    def test_relationship(self):
        self.path.write_bytes(package("a.rels", b'<Relationship TargetMode="Ext&#101;rnal"/>'))
        self.assertEqual(office_defense.inspect_ooxml(self.path)["count"], 1)
        self.path.write_bytes(package("a.rels", b"<broken"))
        self.assertEqual(office_defense.inspect_ooxml(self.path)["status"], "error")

    def test_detection_and_gaps(self):
        data = {"checks": {"clam": {"status": "detected"}, "x": {"status": "timeout"}}}
        cases.assess(data)
        self.assertEqual(data["assessment"]["verdict"], "DETECTED")
        self.assertFalse(data["assessment"]["complete"])

    def test_warning(self):
        with patch.object(pdf_defense.shutil, "which", return_value="qpdf"), \
             patch.object(pdf_defense, "bounded_run", return_value=(3, "warning", False)):
            self.assertEqual(pdf_defense.run_check("qpdf", ["qpdf"], 1)["status"], "warning")

    def test_omissions(self):
        data = {"profile": "quick", "omitted": 4, "checks": {"a": {"status": "ok"}}}
        cases.assess(data)
        self.assertEqual(data["assessment"]["total"], 5)
        self.assertEqual(data["assessment"]["verdict"], "UNRESOLVED")

    def test_limit_is_not_detection(self):
        with patch.object(pdf_defense.shutil, "which", return_value="clamscan"), \
             patch.object(pdf_defense, "bounded_run", return_value=(
                 1, "sample: Heuristics.Limits.Exceeded.MaxFileSize FOUND", False)):
            self.assertEqual(pdf_defense.run_check("clamscan", ["clamscan"], 1)["status"], "incomplete")

    @unittest.skipUnless(__import__("os").name == "posix", "POSIX pipes")
    def test_rule_streams(self):
        import sys
        result = pdf_defense.run_check("yara", [sys.executable, "-c",
            "import sys; print('match'); print('warning', file=sys.stderr)"], 5)
        self.assertEqual(result["matches"], "match")
        self.assertEqual(result["diagnostics"], "warning")
