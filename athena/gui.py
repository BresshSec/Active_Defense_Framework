"""Local desktop client. Only the Tk main thread touches widgets."""
import json
from pathlib import Path
from queue import Empty, Queue
import subprocess
import sys
from threading import Thread
import tkinter as tk
from tkinter import filedialog, ttk
from tkinter.scrolledtext import ScrolledText

from . import cases, history as catalog
import sqlite3
from tkinter import simpledialog

BG, PANEL, INK, SOFT, BLUE = "#101725", "#192438", "#ecf3ff", "#a9bdd9", "#76c6ff"


def arguments(module, path, profile):
    if module == "batch":
        return [path, "--profile", profile]
    if module == "yara":
        return [path]
    return [path, "--checks", "all"]


def summary(manifest):
    meta = json.loads(manifest.read_text(encoding="utf-8"))
    lines = [meta["case_id"], meta["module"].upper() + "   /   exit " + str(meta["result_code"])]
    if meta["result_code"]:
        lines.append("Run failed or interrupted. Check terminal diagnostics.")
    for name in meta["artifacts"]:
        path = Path(name)
        if path.suffix != ".json" or path.parent != manifest.parent:
            continue
        expected = meta.get("sha256", {}).get(name)
        if expected and cases.digest_file(path) != expected:
            lines.append("Integrity mismatch. Results withheld.")
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("case_id") != meta["case_id"]:
            lines.append("Case ID mismatch. Results withheld.")
            continue
        lines.extend(["", data["file"], "", *data.get("observations", []), ""])
        if "priority" in data:
            if not data["priority"]["reasons"]:
                lines.append("No weighted signal. Inspect coverage before deciding.")
            for kind, value in data["indicators"][:20]:
                lines.append(f"{kind}: {value}")
            try:
                for cid, count in catalog.related(manifest.parent.parent, meta["case_id"]):
                    lines.append(f"Related: {cid} ({count} shared)")
            except (OSError, sqlite3.Error):
                lines.append("History unavailable")
        for label, check in data["checks"].items():
            lines.append(f"{check['status'].upper():16} {label}")
            if label in ("content_tree", "conversion", "pe", "visual"):
                lines.extend(check["output"].splitlines()[:30])
    if not meta["artifacts"]:
        lines.append("No reports generated.")
    elif len(lines) <= 3:
        lines.append("Custom output: " + meta["output_dir"])
    return "\n".join(lines)


def launch(run_module, modules):
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"Desktop unavailable: {exc}", file=sys.stderr)
        return 2
    root.title("Athena Defense")
    root.geometry("920x590")
    root.minsize(780, 500)
    root.configure(bg=BG, padx=24, pady=20)
    root.columnconfigure(1, weight=1)
    root.rowconfigure(4, weight=1)
    events = Queue()
    state = {"busy": False, "manifest": None}
    history = []
    module = tk.StringVar(value="file")
    profile = tk.StringVar(value="quick")
    status = tk.StringVar(value="Ready")

    def label(text, size=11, color=SOFT):
        return tk.Label(root, text=text, bg=BG, fg=color, font=("Sans", size, "bold"))

    def button(title, action):
        return tk.Button(root, text=title, command=action, bg=BLUE, fg=BG,
                         relief="flat", padx=14, pady=6, font=("Sans", 10, "bold"))

    def show(message):
        body.configure(state="normal")
        body.delete("1.0", "end")
        body.insert("1.0", message)
        body.configure(state="disabled")

    def refresh():
        history.clear()
        recent.delete(0, "end")
        for path in sorted(cases.ROOT.glob("AD-*/case.json"), reverse=True)[:50]:
            history.append(path)
            recent.insert("end", path.parent.name)

    def lookup():
        query = simpledialog.askstring("Case search", "Exact host, SHA-256 or case ID (blank for recent)", parent=root)
        if query is None:
            return
        try:
            rows = catalog.search(cases.ROOT, query)
        except (OSError, sqlite3.Error) as exc:
            show(str(exc))
            return
        history.clear()
        recent.delete(0, "end")
        for cid, *_ in rows:
            history.append(cases.ROOT / cid / "case.json")
            recent.insert("end", cid)
        show(f"{len(rows)} indexed results. Select a case on the left.")

    def display(path):
        state["manifest"] = path
        folder.configure(state="normal")
        try:
            show(summary(path))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            show(f"Cannot read case: {exc}")

    def browse():
        picker = filedialog.askdirectory if module.get() == "batch" else filedialog.askopenfilename
        path = picker(parent=root)
        if path:
            target.delete(0, "end")
            target.insert(0, path)

    def worker(name, args):
        results = []
        try:
            code = run_module(name, args, results.append)
            events.put((results[0] if results else None, "Finished" if not code else "Run failed"))
        except Exception as exc:
            events.put((None, str(exc)))

    def poll():
        try:
            path, message = events.get_nowait()
        except Empty:
            root.after(150, poll)
            return
        state["busy"] = False
        progress.stop()
        start.configure(state="normal")
        status.set(message)
        refresh()
        if path:
            display(path)
        else:
            show(message + "\nNo case created. Check the input and terminal output.")

    def scan():
        raw = target.get()
        path = Path(raw).expanduser()
        name = module.get()
        if not raw or not (path.is_dir() if name == "batch" else path.is_file()):
            status.set("Select a folder for Batch or a regular file for other modules.")
            return
        args = arguments(name, str(path.resolve()), profile.get())
        state["busy"] = True
        start.configure(state="disabled")
        folder.configure(state="disabled")
        status.set("Running " + name + " …")
        show(str(path))
        progress.start(15)
        Thread(target=worker, args=(name, args)).start()
        root.after(150, poll)

    def close():
        if state["busy"]:
            status.set("Scan in progress. Wait for completion before closing.")
        else:
            root.destroy()

    def open_folder():
        try:
            subprocess.Popen(["xdg-open", str(state["manifest"].parent)])
        except OSError as exc:
            status.set(str(exc))

    label("ATHENA  /  Defense", 19, INK).grid(row=0, column=0, sticky="w")
    label("LOCAL STATIC ANALYSIS", 10, BLUE).grid(row=0, column=1, columnspan=2, sticky="e")
    options = tk.Frame(root, bg=BG)
    options.grid(row=1, column=0, columnspan=3, sticky="w", pady=16)
    for title, variable, values in [("Module", module, modules), ("Batch profile", profile, ("quick", "deep"))]:
        tk.Label(options, text=title, bg=BG, fg=SOFT).pack(side="left")
        ttk.Combobox(options, textvariable=variable, values=values, width=12,
                     state="readonly").pack(side="left", padx=(8, 24))
    button("Search cases", lookup).grid(row=1, column=2, sticky="e")
    target = tk.Entry(root, bg=PANEL, fg=INK, insertbackground=INK, relief="flat", width=25)
    target.grid(row=2, column=0, columnspan=2, sticky="ew", ipady=9, padx=(0, 10))
    choose = button("Browse", browse)
    choose.grid(row=2, column=2, sticky="w")
    start = button("Run analysis", scan)
    start.grid(row=2, column=2, sticky="e", padx=(104, 0))
    label("Recent cases").grid(row=3, column=0, sticky="w", pady=14)
    label("Findings and check status").grid(row=3, column=1, sticky="w")
    folder = button("Case folder", open_folder)
    folder.grid(row=3, column=2, sticky="e")
    folder.configure(state="disabled")
    recent = tk.Listbox(root, width=29, fg=SOFT, bg=PANEL, relief="flat",
                        font=("Monospace", 10), selectbackground=BLUE, selectforeground=BG)
    recent.grid(row=4, column=0, sticky="nsew", padx=(0, 12))
    recent.bind("<<ListboxSelect>>", lambda _: display(history[recent.curselection()[0]])
                if recent.curselection() else None)
    body = ScrolledText(root, width=36, height=10, bg=PANEL, fg=INK, wrap="word",
                        relief="flat", padx=14, pady=12, font=("Monospace", 10))
    body.grid(row=4, column=1, columnspan=2, sticky="nsew")
    progress = ttk.Progressbar(root, mode="indeterminate")
    progress.grid(row=5, column=0, columnspan=3, sticky="ew", pady=10)
    tk.Label(root, textvariable=status, fg=BLUE, bg=BG).grid(row=6, column=0, columnspan=3, sticky="w")
    show("Select a module and browse for a sample.\n\nBatch scans one folder. Deep includes ClamAV.\n\nA completed scan does not establish safety.")
    refresh()
    root.protocol("WM_DELETE_WINDOW", close)
    root.mainloop()
    return 0
