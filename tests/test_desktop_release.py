import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from athena import cases
from athena.modules import batch_defense as batch, pdf_defense as pdf


class Regression(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.sample = self.root / "sample.txt"
        self.sample.write_text("demo")

    def test_batch(self):
        for state, code, expected in [("detected", 1, "detected"), ("timeout", None, "incomplete"),
                                      ("exit_error", 2, "incomplete"), ("ok", 0, "ok")]:
            with self.subTest(state=state), patch.object(batch, "run_check", side_effect=[
                    dict(status="ok", output="text"), dict(status=state, exit_code=code, output="")]):
                result = batch.scan_file(self.sample, "deep", 100)
                self.assertEqual(result["status"], expected)
                self.assertEqual(result["complete"], code in (0, 1))

    def test_omitted(self):
        for index in range(5):
            (self.root / str(index)).touch()
        self.assertEqual(batch.collect_files(self.root, False, 2)[1], 4)

    def test_manifest(self):
        token = cases.active_files.set([])
        self.addCleanup(cases.active_files.reset, token)
        cid, folder = cases.create_case("file", self.root)
        (self.root / "unrelated.pdf").touch()
        path = self.root / "results.json"
        cases.write_results(path, {})
        manifest = cases.save_manifest(cid, folder, "file", "2026-01-01T00:00:00", self.root, 0)
        self.assertEqual(json.loads(manifest.read_text())["artifacts"], [str(path.absolute())])

    @unittest.skipUnless(os.name == "posix", "Kali subprocess handling")
    def test_output_limit_and_deadline(self):
        code, preview, truncated = pdf.bounded_run([sys.executable, "-c", "print('x'*500000)"], 5, 32)
        self.assertEqual((code, preview, truncated), (0, "x"*32, True))
        with self.assertRaises(subprocess.TimeoutExpired):
            pdf.bounded_run([sys.executable, "-c", "import time; time.sleep(5)"], 0.1)
