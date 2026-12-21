# Athena Defense

## Offline evidence and coverage

Each new report starts with a verdict and a separate completion count. COMPLETE refers
only to selected checks (files in Batch). REVIEW includes informational observations.
DETECTED is a scanner alert, never a final classification. Missing engines, errors,
truncation, known ClamAV size/recursion alerts and omitted files reduce coverage.
YARA keeps diagnostics separate. Directory coverage remains unverified.
The manifest stores SHA-256 for each output. The GUI checks the JSON against this
local manifest before showing the findings. This cannot authenticate a rewritten manifest.

Email attachments, Archive inventory, Office OOXML, File archive checks and selected
Deep Batch formats include a content_tree. It inventories MIME parts and ZIP members
in memory, hashes them, checks literal PDF markers, executable names, HTML link mismatch
and Office macro names. It does not run every external engine on each child or decrypt
documents. Numbered entries refer to the zero-based JSON items array. Bounds per tree:
200 objects, five levels, 64 MiB total including the root, 16 MiB per ZIP entry.
Worker timeout 25 seconds. POSIX worker limits: 15 seconds CPU and 512 MiB address space.
These limits apply to this worker only. Other parsers still run separately. Use an
isolated unprivileged VM with networking disabled. No external reputation lookup is added.

For a benign demo, select Email and `examples/triage-demo.eml` with an HTML link whose displayed
and destination hosts differ. Review content_tree in the GUI, then the case PDF and JSON.
Run tests from the checkout with `python3 -m unittest discover -s tests -v`.

## Desktop preview for Kali

Run `bash install-kali.sh` from this checkout, then `Athenadef gui` from your desktop session.
Existing installations pointing to this checkout only need `sudo apt install python3-tk xdg-utils`.
The original CLI remains available via `Athenadef`.

Choose a module, browse for a file (a directory for Batch), then select **Run analysis**.
Single-file modules use all checks. Batch is non-recursive and defaults to quick (no ClamAV).
Select deep for antivirus checks. YARA uses bundled rules. Review the latest 50 local cases
and open their folders to inspect the JSON and PDF. Older cases without matching case IDs
may require manual review. Keep the terminal open for diagnostic messages.

Batch status reflects selected checks: detected indicates a ClamAV alert excluding recognized limit warnings, incomplete indicates
a check could not finish, review indicates observations, and ok means no observation was raised.
A detection can coexist with incomplete coverage (see `complete` in JSON).
Skipped files and scan errors count as incomplete in the summary.
The normal case directory isolates each run. Reusing a custom output directory can overwrite
earlier reports with matching filenames. External tool previews retain the first 100,000 bytes
of combined output. Run as an unprivileged user in an isolated analysis environment.

## CLI overview

An interactive, local defense framework for Kali Linux. Launch it by typing `Athenadef`. On a Kali desktop with Xfce, it opens a new maximized terminal window. On a headless system it runs in the current terminal. The blue manager offers PDF, File, Email, Archive, Office, Batch, and YARA Defense. The PDF module retains its red banner. Every scan gets a local case folder with a PDF report, JSON evidence, and case manifest.

## Install

From the cloned repository, run:

```bash
bash install-kali.sh
```

The installer uses Kali's package repositories and installs Python, ReportLab, `file`, Poppler tools, `qpdf`, `pdfid`, `pdf-parser`, ClamAV, ExifTool, Xfce Terminal, `oletools`, and YARA. On amd64/arm64 it also attempts to install optional `binwalk3`. It creates `/usr/local/bin/Athenadef`, pointing to this checkout. Keep the repository in place after installation. Kali removed `peepdf` from its rolling repositories because it depends on Python 2, so PDF Defense uses `pdf-parser` for object inspection. ClamAV signatures need to be current before relying on its result.

## Interactive use

```bash
Athenadef
```

Choose 1 PDF, 2 File, 3 Email (`.eml`), 4 Archive (`.zip`), 5 Office, 6 Batch, or 7 YARA. Select `D` for Doctor (installed tools and ClamAV signature health) or `C` to list previous cases. For single-file modules, enter a file path and select checks. Type check numbers to toggle them, `a` for all, `d` for Defense, `h` for Hunting, or press Enter to run. PDF and File modules also support `r` to clear. Batch Defense offers quick and deep profiles, a recursive option, and size/count limits. Each scan automatically writes to `~/AthenaDefense/cases/AD-.../`; a custom `-o` overrides the report output path, while the case manifest stays in the case folder. Use `Athenadef --inline` to stay in your current terminal.

## Optional command line use

```bash
python3 athena-pdf-defense.py ~/analisi-pdf/example.pdf --checks all
Athenadef pdf ~/analisi-pdf/example.pdf --checks pdfid,qpdf,urls -o ~/reports
Athenadef file ~/Downloads/sample.zip --checks all
Athenadef email ~/Downloads/message.eml --checks all
Athenadef archive ~/Downloads/sample.zip --checks all
Athenadef office ~/Downloads/document.docx --checks all
Athenadef batch ~/Downloads/samples --recursive --profile deep --max-files 100
Athenadef yara ~/Downloads/sample.pdf
Athenadef yara ~/Downloads/sample.pdf --rules ~/rules/my_rules.yar
Athenadef doctor
Athenadef cases
```

PDF Defense: real file type, PDF metadata, suspicious PDF keywords, structural validation, antivirus signatures. PDF Hunting: text, objects, attachments, signatures, embedded images, metadata, and literal URL strings. File Defense: type, MIME, antivirus signatures, metadata. File Hunting: embedded signatures (`binwalk3`), entropy, printable strings, literal URLs, and ZIP member listing without extraction. Email Defense: headers, sender/reply-to mismatch, authentication header claims, attachment names/types/sizes/hashes, and literal links. Archive Defense: ZIP members, path traversal, symlinks, encryption flags, compression ratios, and suspicious names. Office Defense: `oleid`, `mraptor`, `olevba`, `msodde`, and OOXML macro/external link/embedding checks. Batch Defense: bounded, optionally recursive folder triage with one combined report. Its deep profile adds ClamAV and more format-specific checks; quick is the default. YARA Defense: local rule matching using the bundled `rules/athena_triage.yar` or a user-selected rules file. The bundled rules are broad triage indicators, not malware signatures. Reports open with an overview of check status and observations; details follow. URL scans never visit addresses and may miss compressed or encoded URLs. All checks are static; none executes samples or opens attachments. Each external tool has a timeout. Missing tools and failed checks are recorded in the report.

The report may contain confidential text from the PDF. Store and share it accordingly. No automated result proves that a file is safe or that the sender and transaction are legitimate.

