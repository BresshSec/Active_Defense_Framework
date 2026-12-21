"""Bounded local engines. No URLs are opened."""
from collections import Counter
import json
import math
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

MB = 1024 * 1024


def pe(path):
    size = path.stat().st_size
    with path.open("rb") as stream:
        def read(offset, length):
            if offset + length > size:
                raise ValueError("Invalid PE range")
            stream.seek(offset)
            block = stream.read(length)
            if len(block) != length:
                raise ValueError("Short PE read")
            return block

        if stream.read(2) != b"MZ":
            return dict(status="not_applicable", output="No DOS executable signature")
        base = struct.unpack("<I", read(60, 4))[0]
        if read(base, 4) != b"PE\0\0":
            raise ValueError("Missing PE signature")
        cpu, count, _, _, _, opt, attrs = struct.unpack("<HHIIIHH", read(base+4, 20))
        if not 1 <= count <= 96 or not 96 <= opt <= 4096:
            raise ValueError("Invalid header dimensions")
        header = read(base+24, opt)
        magic = struct.unpack_from("<H", header)[0]
        if magic not in (267, 523):
            raise ValueError("Unknown optional header")
        entry = struct.unpack_from("<I", header, 16)[0]
        table = base + 24 + opt
        end = table + 40 * count
        flags, sections = [], []
        for i in range(count):
            row = read(table + 40*i, 40)
            name = ascii(row[:8].rstrip(b"\0").decode("ascii", "replace"))
            virtual, address, length, offset = struct.unpack_from("<IIII", row, 8)
            bits = struct.unpack_from("<I", row, 36)[0]
            if length and offset + length > size:
                raise ValueError("PE section outside file")
            if length:
                end = max(end, offset + length)
            block = read(offset, min(length, 65536)) if length else b""
            entropy = -sum((n/len(block))*math.log2(n/len(block)) for n in Counter(block).values())
            if bits & 0x80000000 and bits & 0x20000000:
                flags.append("Writable executable section")
            if entry and address <= entry < address + max(length, virtual) and not bits & 0x20000000:
                flags.append("Entry point in non-executable section")
            sections.append(dict(name=name, size=length, entropy=round(entropy, 3), flags=hex(bits)))
        flags = sorted(set(flags))
        info = dict(machine=hex(cpu), bits=64 if magic == 523 else 32, dll=bool(attrs & 8192),
                    entry_rva=hex(entry), trailing_bytes=size-end, sections=sections)
        return dict(status="review" if flags else "ok", findings=flags, pe=info,
                    output="\n".join(flags + [json.dumps(info, indent=2)]))


def command(args, timeout=12, codes=(0,)):
    with tempfile.TemporaryFile() as output:
        run = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=output,
                             stderr=subprocess.DEVNULL, timeout=timeout)
        if run.returncode not in codes:
            raise ValueError(args[0] + " failed")
        output.seek(0)
        raw = output.read(131073)
        if len(raw) > 131072:
            raise ValueError(args[0] + " output limit")
        return raw.decode("utf-8", "replace")


def visual(path, pdf):
    gaps, codes, texts = [], [], []
    with tempfile.TemporaryDirectory() as tmp:
        if pdf:
            info = command(["pdfinfo", str(path)])
            pages = int(re.search(r"(?m)^Pages:\s+(\d+)", info)[1])
            if not pages:
                raise ValueError("No pages")
            if pages > 5:
                gaps.append(f"Pages 6-{pages} outside preview")
        else:
            with path.open("rb") as f:
                if not f.read(12).startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff")):
                    return dict(status="not_applicable", output="Only PNG and JPEG supported")
            pages = 1
        for number in range(1, min(pages, 5)+1):
            image = path
            if pdf:
                prefix = str(Path(tmp) / str(number))
                command(["pdftoppm", "-scale-to", "1800", "-png", "-singlefile",
                         "-f", str(number), "-l", str(number), str(path), prefix])
                image = Path(prefix+".png")
            try:
                payload = command(["zbarimg", "--nodbus", "--quiet", str(image)], codes=(0, 4))
                codes.extend(f"Page {number}: {line[:1024]}" for line in payload.splitlines()[:32] if line)
                if len(payload.splitlines()) > 32 or any(len(s)>1024 for s in payload.splitlines()):
                    gaps.append("Barcode output truncated")
            except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                gaps.append(f"Page {number}: zbarimg {type(exc).__name__}")
            try:
                text = command(["tesseract", str(image), "stdout", "-l", "ita+eng"], timeout=18)
                texts.append(f"Page {number}: {text[:8000]}")
                if len(text) > 8000:
                    gaps.append("OCR preview truncated")
            except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                gaps.append(f"Page {number}: tesseract {type(exc).__name__}")
    status = "incomplete" if gaps else "review" if codes else "ok"
    return dict(status=status, findings=codes, gaps=gaps,
                output="\n".join(gaps + codes + texts) or "No text or codes recognized")


def invoke(mode, path, destination=None):
    try:
        args = [sys.executable, "-I", str(Path(__file__).resolve()), mode, str(path.resolve())]
        if destination:
            args.append(str(destination.resolve()))
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, start_new_session=True) as proc:
            try:
                output, _ = proc.communicate(timeout=95 if mode == "pdf" else 40)
            except subprocess.TimeoutExpired:
                if os.name == "posix":
                    import signal
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                else:
                    proc.kill()
                raise
            return json.loads(output)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        return dict(status="incomplete", output=mode + ": " + type(exc).__name__)


def worker():
    if os.name == "posix":
        import resource
        for key, limit in [(resource.RLIMIT_AS, 1024*MB), (resource.RLIMIT_FSIZE, 50*MB),
                           (resource.RLIMIT_CPU, 30)]:
            resource.setrlimit(key, (limit, limit))
    os.environ.update(LC_ALL="C", OMP_THREAD_LIMIT="1", OPENBLAS_NUM_THREADS="1")
    mode, path = sys.argv[1], Path(sys.argv[2])
    if mode == "msg":
        with path.open("rb") as source:
            if source.read(8) != bytes.fromhex("d0cf11e0a1b11ae1"):
                raise ValueError("Expected Outlook compound document")
        dest = Path(sys.argv[3])
        command(["msgconvert", "--outfile", str(dest), str(path)], 25)
        if not 0 < dest.stat().st_size <= 50*MB:
            raise ValueError("Conversion size limit")
        return dict(status="ok", output="Converted locally. Original MAPI properties may be lost.")
    if mode == "pe":
        return pe(path)
    return visual(path, mode == "pdf")


if __name__ == "__main__":
    try:
        print(json.dumps(worker()))
    except FileNotFoundError as exc:
        print(json.dumps(dict(status="unavailable", output="Missing dependency: " + str(exc.filename))))
    except Exception as exc:
        print(json.dumps(dict(status="incomplete", output=type(exc).__name__ + ": " + str(exc)[:180])))
