# Athena Defense

## Desktop 2.6 / OpenVAS reports

Open the OpenVAS page in the Qt console. In demo mode it shows five synthetic rows
on three documentation hosts. Import is disabled in this mode. In local mode choose
**Import CSV Results** and select an existing Greenbone CSV Results export. No scanner
access, credentials, outbound requests or new Python packages are required.

- Supports UTF-8 (optional BOM), comma or semicolon, quoted multiline cells. Requires IP
  or Hostname, NVT Name and CVSS or Severity. Up to 16 MiB and 25,000 rows per snapshot.
- Choose snapshots by UTC import time, filename and digest prefix. Identical bytes reuse
  one snapshot. Results are source rows, not unique vulnerabilities. Source export filters
  determine what is present. No inference about closure or remediation is made.
- Search IP, host, port, NVT name or CVE. Select a row to inspect the original severity
  and solution as plain text. Page size 100. Sorting applies to the visible page.
- Display bands use numeric CVSS when available (Critical >=9, High >=7, Medium >=4,
  Low >0, Info 0). Without a numeric score the source label is used, otherwise Unknown.
  A displayed band may differ from the original scanner label.
- Imported data is kept in gb_reports and gb_rows in the local unencrypted index.sqlite3.
  This includes hostnames, addresses, ports, finding titles, CVEs and solution text.
  Restrict access to the workspace. Reindexing cases does not remove snapshots.
  The case dashboard and monthly case PDF remain separate from scanner counts.

## Desktop 2.5 / team workflow preview

Launch with `Athenadef gui --demo` for synthetic data or `Athenadef gui --qt` for local work.
Use the four dashboard cards to filter cases. Double-click one of the five top indicators
to inspect correlations. The filename column shows the basename for newly indexed cases.
Older rows can be repopulated with `Athenadef history --reindex` while the GUI is closed.
Back up the index first. Reindexing skips unreadable or unverifiable reports.

Investigation stores a free-text analyst, status and latest note in local SQLite.
The timeline shows up to 100 recent saves with the OS login, UTC, assignment, status
and a note-change flag. It does not keep earlier note contents. A stale save is rejected:
copy unsaved edits before refreshing. Review metadata survives reindexing.
The local log can be modified by users with database access. It is not a tamper-proof
audit trail. There is no central identity, role enforcement or multi-host synchronization.
Keep the database on a local disk and restrict the workspace to authorized users.

Monthly PDF summarizes cases created in the selected UTC month, using current assignments
and status. Counts can overlap. No per-case filenames, analyst names or notes are exported.
IOC Explorer exports every match to the current text filter (including beyond 300 displayed
rows). CSV and JSON contain hosts, file hashes, counts and source labels. Treat these
exports as sensitive. Demo exports persist after exit and are marked DEMO.

## Desktop 2.4 features

Launch the maximized Qt console with `Athenadef gui --qt`. Use `Athenadef gui --demo`
to present synthetic data. Demo mode requires Qt and never falls back to the real workspace.
It creates 43 fictional cases in a fresh temporary directory. Scans are simulated,
drop and browse are disabled, health information is illustrative and PDFs are unavailable.
Notes and simulated cases disappear on normal exit. Do not enter real information.

Presentation: show the 14-day UTC volume and all-time verdict ring, open IOC explorer,
double-click billing.example.org, then inspect one of the linked cases. Expand evidence,
add a note and save the review. New analysis simulates a case for the selected module.
Click column headers to sort the visible result set. The priority ring is heuristic.
Local mode uses the existing index. Incomplete cases can overlap with detections.

## Desktop setup

On Kali, run `bash install-kali.sh` after updating. For an existing 2.2 installation,
`sudo apt install python3-pyside6.qtwidgets` is sufficient. Launch `Athenadef gui`.
Use `Athenadef gui --qt` to require PySide6 or `Athenadef gui --classic` for Tk.
A missing Qt import automatically selects Tk. A graphical session is required.

- Dashboard counts successfully indexed cases. Open work includes all cases except Closed.
  Detections and incomplete coverage can overlap. Volume uses UTC dates encoded in the case IDs.
- Drop one local file or folder, check the suggested module and press Run analysis.
  Choose the module manually to override. Dropping does not start a scan.
- Double-click a case to review local evidence. The console checks file hashes against the
  local manifest, not an external signature. Custom output and reports above 64 MiB need
  separate inspection. Exported PDFs open in the system viewer.
- Cases shows the latest 200 matches. IOC explorer lists 300 matching indicators.
  Double-click an indicator to find cases. Notes and status are kept locally in the
  reviews table in index.sqlite3. Reindexing evidence retains notes, including notes
  for cases no longer present. Back up the database separately. Notes are not encrypted
  and only the latest note text is kept. Avoid copying sensitive content into notes.
- Health lists binaries and local ClamAV database timestamps, not a functional engine test.

Demo: scan examples/triage-demo.eml twice, open IOC explorer, double-click example.org,
inspect a case and save an Investigating review. Run the Qt smoke test on Kali with
`QT_QPA_PLATFORM=offscreen python3 -m unittest discover -s tests -p test_console23.py -v`.

## Core 2.1 / 2.2 preview

Update the feature branch with `git pull --ff-only` and rerun `bash install-kali.sh` on Kali.
Optional engines use Tesseract (Italian and English), ZBar, Poppler and msgconvert.
Use an isolated, unprivileged VM. Verify that optional packages installed before the demo.

- Email accepts EML and MSG. MSG conversion uses a temporary EML, retaining the original
  hash. Conversion may omit MAPI properties. Confirm findings against the original.
- File checks `pe` and `visual` cover PE header/section inspection and PNG/JPEG OCR with
  barcode recognition. PE entropy samples the first 64 KiB per section. Trailing bytes
  can include signatures. No trust verification or program execution is performed.
- PDF check `visual` renders up to five pages at 1800 pixels on the longest edge.
  Longer documents are marked incomplete. OCR and barcodes can be missed.
  Recognized text and codes are included in local evidence. No links are opened.
- Batch Deep applies visual checks to recognized PDF and named JPEG/PNG inputs.
  Embedded objects receive the existing lightweight tree inspection, not all engines.
- GUI Search cases and `Athenadef history` list up to 100 indexed cases. Try
  `Athenadef history example.org`, an exact SHA-256 or case ID. Run
  `Athenadef history --reindex` while idle to clear and rebuild the derived index from
  intact, successful cases with matching manifest hashes and JSON up to 64 MiB.
  Cases predating manifest hashes need manual review. The index is a snapshot.
  Rebuild after removing or modifying cases. Custom outputs must remain available.
- SQLite at ~/AthenaDefense/cases/index.sqlite3 stores case metadata, SHA-256 and
  normalized URL hosts from selected checks. Treat this unencrypted database as sensitive.
  Shared indicators are investigative leads, including benign shared infrastructure.

Triage priority is experimental, not calibrated or a probability. Each category counts
once per report (including Batch), capped at 100. Scanner alert 90, YARA 25, link host
mismatch 25, PE anomaly 20, executable 15, reply mismatch 10, macro 10, literal PDF
marker 10, barcode 5. Zero means no weighted evidence. Always inspect coverage.
The CLI and GUI still work without indexing if SQLite cannot write.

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
The classic interface requires python3-tk and xdg-utils.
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

