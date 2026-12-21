"""Offline content triage. No extraction to disk or external lookups."""
from email import policy
from email.parser import BytesParser
import hashlib
from html.parser import HTMLParser
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit
import zipfile

MB = 1024 ** 2
OFFICE = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm", ".xlam"}
ACTIVE = {".exe", ".scr", ".com", ".js", ".vbs", ".ps1", ".hta", ".lnk", ".cmd", ".bat", ".msi"}


def identify(head):
    if b"%PDF-" in head[:1024]:
        return "pdf"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return "zip"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if head.startswith(b"MZ"):
        return "mz"
    if head.startswith(b"{\\rtf"):
        return "rtf"
    if len(set(re.findall(rb"(?im)^(from|subject|mime-version|received|date):", head.lower()))) >= 2:
        return "eml"
    return "unknown"


def route(path):
    with path.open("rb") as stream:
        kind = identify(stream.read(8192))
    suffix = path.suffix.lower()
    if kind == "zip":
        with zipfile.ZipFile(path) as archive:
            if "[Content_Types].xml" in archive.namelist():
                return ".docx", suffix not in OFFICE
    if kind == "ole" and suffix == ".msg":
        return ".msg", False
    if kind == "ole":
        return ".doc", suffix not in {".doc", ".xls", ".ppt"}
    if kind == "mz":
        return ".exe", suffix not in ACTIVE
    if kind == "unknown":
        return suffix, False
    return "." + kind, suffix != "." + kind


class Links(HTMLParser):
    def __init__(self, note):
        super().__init__()
        self.note = note
        self.href = None
        self.label = ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.href = dict(attrs).get("href") or ""
            self.label = ""
        if tag == "form":
            self.note("HTML form")

    def handle_data(self, data):
        if self.href:
            self.label += data[:max(0, 512 - len(self.label))]

    def handle_endtag(self, tag):
        if tag != "a" or not self.href:
            return
        dest = urlsplit(self.href)
        shown = urlsplit(self.label.strip())
        if shown.hostname and shown.hostname != dest.hostname:
            self.note("Visible and actual link hosts differ")
        if dest.username or "xn--" in (dest.hostname or ""):
            self.note("URL userinfo or internationalized domain")
        self.href = None


class Tree:
    def __init__(self, budget=64 * MB, limit=200, depth=5):
        self.budget, self.limit, self.depth = budget, limit, depth
        self.items, self.flags, self.gaps = [], [], []

    def visit(self, name, raw, level=0, hint=None):
        name = ascii(name[:160])[1:-1]
        if len(self.items) >= self.limit or level > self.depth or len(raw) > self.budget:
            self.gaps.append("Depth, count or decoded byte limit")
            return
        self.budget -= len(raw)
        kind = identify(raw[:8192])
        suffix = Path(name).suffix.lower()
        index = len(self.items)
        self.items.append(dict(name=name, depth=level, kind=kind, size=len(raw),
                               sha256=hashlib.sha256(raw).hexdigest()))
        def note(reason):
            if len(self.flags) < 200:
                self.flags.append(f"#{index} {name}: {reason}")
        if suffix in ACTIVE or kind == "mz":
            note("Executable or script")
        if kind == "pdf":
            if suffix != ".pdf":
                note("PDF signature conflicts with name")
            for marker in (b"/JavaScript", b"/JS", b"/Launch", b"/OpenAction", b"/EmbeddedFile", b"/XFA"):
                if marker in raw:
                    note("Literal PDF marker " + marker.decode())
            if b"/Encrypt" in raw or b"/EmbeddedFile" in raw:
                self.gaps.append(f"#{index} PDF encryption or embedding requires dedicated review")
        if suffix in {".7z", ".rar", ".gz", ".iso", ".msg"}:
            self.gaps.append(f"#{index} unsupported container")
        if hint == "email" or kind == "eml" or suffix == ".eml":
            message = BytesParser(policy=policy.default).parsebytes(raw)
            for i, part in enumerate(message.walk()):
                if i >= 400 or len(self.items) >= self.limit:
                    self.gaps.append("MIME part limit")
                    break
                if part.is_multipart():
                    continue
                payload = part.get_payload(decode=True)
                if part.defects or payload is None:
                    self.gaps.append("Malformed MIME part")
                if payload is None:
                    continue
                if part.get_content_type() == "text/html":
                    if len(payload) > MB:
                        self.gaps.append("HTML preview limit")
                    parser = Links(note)
                    parser.feed(payload[:MB].decode(part.get_content_charset() or "utf-8", "replace"))
                    parser.close()
                if part.get_filename() or part.get_content_disposition() == "attachment" or part.get_content_maintype() != "text":
                    self.visit(part.get_filename() or "unnamed", payload, level + 1)
        elif kind == "zip" or suffix == ".zip" or hint == "archive":
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                for i, member in enumerate(archive.infolist()):
                    if i >= self.limit or len(self.items) >= self.limit or level >= self.depth:
                        self.gaps.append("ZIP count or depth limit")
                        break
                    if member.is_dir():
                        continue
                    key = member.filename.replace("\\", "/")
                    if key.startswith("/") or ".." in key.split("/") or re.match("^[A-Za-z]:", key):
                        note("Unsafe archive path")
                    if key.lower().endswith("vbaproject.bin"):
                        note("Office macro project")
                    if member.flag_bits & 1 or member.file_size > min(16 * MB, self.budget):
                        self.gaps.append(f"#{index} encrypted or oversized ZIP member {i}")
                        continue
                    with archive.open(member) as stream:
                        child = stream.read(member.file_size + 1)
                    self.visit(key, child, level + 1)
        self.items[index]["children_end"] = len(self.items)

    def report(self):
        lines = [f"Objects: {len(self.items)} (including root)", *self.flags, *self.gaps[:30]]
        return dict(status="incomplete" if self.gaps else "review" if self.flags else "ok",
                    output="\n".join(lines), items=self.items, findings=self.flags, gaps=self.gaps[:200])


def inspect(path, hint):
    try:
        run = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), str(path), hint],
                             stdin=subprocess.DEVNULL, capture_output=True, timeout=25, check=True)
        return json.loads(run.stdout)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return dict(status="incomplete", output="Content worker failed: " + type(exc).__name__)


if __name__ == "__main__":
    if os.name == "posix":
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (15, 16))
        resource.setrlimit(resource.RLIMIT_AS, (512 * MB, 512 * MB))
    tree = Tree()
    source = Path(sys.argv[1])
    try:
        with source.open("rb") as stream:
            tree.visit(source.name, stream.read(64 * MB + 1), hint=sys.argv[2])
    except Exception as exc:
        tree.gaps.append("Parser stopped: " + type(exc).__name__)
    print(json.dumps(tree.report(), ensure_ascii=True))
