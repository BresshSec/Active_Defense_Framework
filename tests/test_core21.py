from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from athena import engines, history, cases
from athena.modules import email_defense


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.sample = self.root / "sample"

    def test_pe(self):
        raw = bytearray(1024)
        raw[:2] = b"MZ"
        struct.pack_into("<I", raw, 60, 128)
        struct.pack_into("<4sHHIIIHH", raw, 128, b"PE\0\0", 332, 1, 0, 0, 0, 224, 2)
        struct.pack_into("<H", raw, 152, 267)
        struct.pack_into("<8sIIII", raw, 376, b".text", 512, 4096, 512, 512)
        struct.pack_into("<I", raw, 412, 0xe0000020)
        self.sample.write_bytes(raw)
        result = engines.invoke("pe", self.sample)
        self.assertEqual(result["status"], "review", result)
        self.assertEqual(result["pe"]["bits"], 32)
        self.sample.write_bytes(b"MZ")
        self.assertEqual(engines.invoke("pe", self.sample)["status"], "incomplete")

    def test_visual(self):
        def fake(args, **kw):
            return {"pdfinfo": "Pages: 6", "pdftoppm": "", "tesseract": "test",
                    "zbarimg": "QR-Code:https://example.org/"}[args[0]]
        with patch.object(engines, "command", side_effect=fake):
            result = engines.visual(self.sample, True)
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(len(result["findings"]), 5)

    def test_missing_ocr(self):
        self.sample.write_bytes(b"\xff\xd8\xff")
        with patch.object(engines, "command", side_effect=FileNotFoundError):
            self.assertEqual(engines.visual(self.sample, False)["status"], "incomplete")

    def test_msg(self):
        def fake(mode, path, dest):
            dest.write_bytes(b"From: a@example.org\nReply-To: b@example.org\n\nDemo")
            return dict(status="ok", output="test")
        with patch.object(engines, "invoke", side_effect=fake):
            rows, _ = email_defense.analyze_path(self.root/"sample.msg", ["headers"], b"")
        self.assertTrue(rows["headers"]["reply_mismatch"])

    def test_bad_msg(self):
        path = self.root/"bad.msg"
        path.write_bytes(b"not msg")
        rows, _ = email_defense.analyze_path(path, ["headers"], b"")
        self.assertEqual(rows["conversion"]["status"], "incomplete")

    def test_score(self):
        data = {"checks": {"a": {"status": "detected"}, "b": {"status": "detected"},
                           "headers": {"status": "ok", "reply_mismatch": True},
                           "yara": {"status": "review", "matches": "sample"}}}
        history.enrich(data)
        self.assertEqual(data["priority"]["score"], 100)
        self.assertEqual(len(data["priority"]["reasons"]), 3)

    def test_index(self):
        for cid in ("AD-1", "AD-2"):
            folder = self.root/cid
            folder.mkdir()
            path = folder/"report.json"
            data = {"case_id": cid, "checks": {"links": {"status": "ok",
                    "output": "https://EXAMPLE.org/private?token=redacted"}}}
            history.enrich(data)
            cases.assess(data)
            path.write_text(json.dumps(data))
            meta = dict(case_id=cid, result_code=0, module="email", output_dir=str(folder),
                        artifacts=[str(path)], sha256={str(path): hashlib.sha256(path.read_bytes()).hexdigest()})
            manifest = folder/"case.json"
            manifest.write_text(json.dumps(meta))
            self.assertTrue(history.index(manifest))
            self.assertTrue(history.index(manifest))
        self.assertEqual(len(history.search(self.root, "example.org")), 2)
        self.assertEqual(history.related(self.root, "AD-1"), [("AD-2", 1)])
        self.assertNotIn(b"redacted", (self.root/"index.sqlite3").read_bytes())
        path.write_text("{}")
        with redirect_stdout(io.StringIO()):
            history.cli(self.root, ["--reindex"])
        self.assertEqual(len(history.search(self.root)), 1)
