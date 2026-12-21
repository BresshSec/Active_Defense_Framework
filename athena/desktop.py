"""Athena Defense 2.6 desktop console."""
from pathlib import Path
import sqlite3
from datetime import datetime, timezone
from . import exports, greenbone
import tempfile
from . import demo as training
from .visuals import icon, Badge, Graphic
from PySide6.QtCore import QSize
from PySide6.QtWidgets import QTreeWidget, QTreeWidgetItem

from PySide6.QtCore import Qt, QThread, QUrl, QPropertyAnimation, QEasingCurve
from PySide6.QtGui import QDesktopServices, QColor
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QLabel, QPushButton, QComboBox,
    QLineEdit, QCheckBox, QProgressBar, QStackedWidget, QTableWidget,
    QTableWidgetItem, QHeaderView, QAbstractItemView, QVBoxLayout,
    QHBoxLayout, QFileDialog, QPlainTextEdit, QTabWidget, QGraphicsOpacityEffect,
    QMessageBox,
)
from . import cases, doctor, history, console_data as model

STYLE = """
QWidget {background:#101622;color:#dce7fa;font:10pt 'DejaVu Sans'}
#rail {background:#151f31;border-right:1px solid #273650}
#rail QLabel {background:transparent}
#brand {color:#81d9ff;font:bold 17pt 'DejaVu Sans';letter-spacing:3px}
#heading {font:bold 20pt 'DejaVu Sans'}
#hint {color:#9baecb;background:transparent}
#caption {font:bold 11pt 'DejaVu Sans';background:transparent}
#panel {background:#182337;border:1px solid #263851;border-radius:12px}
#number {font:bold 22pt 'DejaVu Sans';background:transparent}
QPushButton,QComboBox,QLineEdit {background:#1b2940;border:1px solid #31425e;border-radius:7px;padding:9px 13px}
QPushButton:hover,QLineEdit:focus {border-color:#68caff}
QPushButton:disabled {color:#7989a1}
QPushButton#primary {background:#82d8ff;color:#0c1a31;font-weight:bold}
QPushButton#nav {text-align:left;background:transparent;border:0;padding:13px;color:#aabedc}
QPushButton#nav:checked,QPushButton#nav:hover {color:#8edfff;background:#233852}
QTableWidget,QPlainTextEdit {background:#151f30;alternate-background-color:#192538;
 border:1px solid #253754;border-radius:8px;selection-background-color:#27476b;selection-color:white}
QHeaderView::section {background:#202f47;color:#adc2df;padding:9px;border:none;text-align:left}
QTableWidget::item {padding:5px}
QTabWidget::pane {border:0}
QTabBar::tab {padding:10px 18px;color:#9eb1ce;background:#182337}
QTabBar::tab:selected {color:#91dfff;border-bottom:2px solid #74d6ff}
QProgressBar {background:#263654;border:0;border-radius:4px}
QProgressBar::chunk {background:#71cfff;border-radius:4px}
#drop {border:2px dashed #3e668b;background:#152337;color:#a7dbff;border-radius:14px;font:bold 14pt 'DejaVu Sans'}
"""
COLORS = {"DETECTED":"#ff8294", "REVIEW":"#f4c77c", "Incomplete":"#f4c77c",
          "available":"#64dfc0", "Closed":"#64dfc0", "missing":"#ff8294"}


def label(text, name="hint"):
    obj = QLabel()
    obj.setTextFormat(Qt.TextFormat.PlainText)
    obj.setText(text)
    obj.setObjectName(name)
    return obj


def button(text, fn, name=""):
    obj = QPushButton(text)
    obj.setObjectName(name)
    obj.clicked.connect(lambda checked=False: fn())
    return obj


def row(parent, *items):
    layout = QHBoxLayout()
    parent.addLayout(layout)
    for item in items:
        if item is None:
            layout.addStretch()
        else:
            layout.addWidget(item)
    return layout


def table(columns, stretch=0):
    obj = QTableWidget(0,len(columns))
    obj.setHorizontalHeaderLabels(columns)
    obj.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    obj.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    obj.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    obj.setAlternatingRowColors(True)
    obj.setShowGrid(False)
    obj.verticalHeader().hide()
    obj.verticalHeader().setDefaultSectionSize(37)
    obj.badge = Badge(obj)
    obj.setItemDelegate(obj.badge)
    header = obj.horizontalHeader()
    header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    header.setSortIndicator(-1,Qt.SortOrder.AscendingOrder)
    header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    header.setSectionResizeMode(stretch,QHeaderView.ResizeMode.Stretch)
    return obj


class NumericCell(QTableWidgetItem):
    def __lt__(self,other):
        return int(self.text().split("/")[0]) < int(other.text().split("/")[0])


def fill(obj, rows):
    obj.setSortingEnabled(False)
    obj.setRowCount(0)
    obj.setRowCount(len(rows))
    for i, values in enumerate(rows):
        for j, value in enumerate(values):
            cell = (NumericCell if isinstance(value,int) or str(value).endswith("/100") and str(value)[:-4].isdigit() else QTableWidgetItem)(str(value))
            if str(value) in COLORS:
                cell.setForeground(QColor(COLORS[str(value)]))
            obj.setItem(i,j,cell)
    obj.setSortingEnabled(True)


class ImportReport(QThread):
    def __init__(self,root,path):
        super().__init__()
        self.root,self.path = root,path
        self.failure = ""

    def run(self):
        try:
            if not self.path.is_file():
                raise ValueError("Select a regular CSV file")
            with self.path.open("rb") as stream:
                raw = stream.read(greenbone.MAX_BYTES+1)
            self.digest,self.added = greenbone.ingest(self.root,raw,self.path.name)
        except Exception as exc:
            self.failure = str(exc) or type(exc).__name__


class Scan(QThread):
    def __init__(self, run_module, name, args):
        super().__init__()
        self.runner, self.module, self.args = run_module, name, args
        self.output = []
        self.failure = ""

    def run(self):
        try:
            code = self.runner(self.module,self.args,self.output.append)
            if code:
                self.failure = f"Analysis failed (exit {code}). See terminal output."
            elif not self.output:
                self.failure = "No case produced. Check input."
        except Exception as exc:
            self.failure = str(exc)


class Console(QMainWindow):
    pages = ("Dashboard", "New analysis", "Cases", "Investigation", "IOC explorer", "System health", "OpenVAS")
    columns = ("Case ID","File","UTC","Analyst","Module","Verdict","Priority","Coverage","Status")

    def __init__(self, runner, modules, root=None, demo=False):
        super().__init__()
        if demo and (root is None or root == cases.ROOT):
            raise ValueError("Dedicated demo directory required")
        self.demo = demo
        self.root = root or cases.ROOT
        self.setWindowIcon(icon(6))
        self.runner, self.job, self.cid = runner, None, None
        self.setWindowTitle("Athena Defense 2.6  /  "+("DEMO — synthetic data" if demo else "Security operations"))
        self.setAcceptDrops(not demo)
        self.resize(1190,760)
        self.setMinimumSize(930,620)
        self.setStyleSheet(STYLE)
        shell = QWidget()
        self.setCentralWidget(shell)
        grid = QHBoxLayout(shell)
        grid.setContentsMargins(0,0,0,0)
        rail = QWidget()
        rail.setObjectName("rail")
        rail.setFixedWidth(205)
        grid.addWidget(rail)
        nav = QVBoxLayout(rail)
        nav.setContentsMargins(16,28,16,20)
        mark = label("")
        mark.setPixmap(icon(6).pixmap(26,26))
        row(nav,mark,label("ATHENA","brand"),None)
        nav.addWidget(label("Defense   /   2.6"))
        nav.addSpacing(12)
        self.buttons = []
        for i, name in enumerate(self.pages):
            if i in (0,2,5):
                nav.addSpacing(8)
                nav.addWidget(label({0:"OVERVIEW",2:"ANALYSIS",5:"SYSTEM"}[i]))
            btn = button(name, lambda i=i: self.go(i), "nav")
            btn.setIcon(icon(i))
            btn.setIconSize(QSize(18,18))
            btn.setCheckable(True)
            nav.addWidget(btn)
            self.buttons.append(btn)
        nav.addStretch()
        nav.addWidget(label("DEMO" if demo else "LOCAL WORKSPACE"))
        nav.addWidget(label("Synthetic data" if demo else "Static analysis"))
        main = QVBoxLayout()
        main.setContentsMargins(22,22,28,18)
        main.setSpacing(15)
        grid.addLayout(main,1)
        if demo:
            banner = label("DEMO   /   Synthetic data only    •    Changes discarded on exit")
            banner.setStyleSheet("background:#49381e;color:#ffd98e;padding:6px;border-radius:6px")
            main.addWidget(banner)
        self.title = label("","heading")
        row(main,self.title,None,button("Refresh",self.reload_page),button("+  New analysis",lambda:self.go(1),"primary"))
        self.stack = QStackedWidget()
        main.addWidget(self.stack,1)
        self.effect = QGraphicsOpacityEffect(self.stack)
        self.stack.setGraphicsEffect(self.effect)
        self.fade = QPropertyAnimation(self.effect,b"opacity",self)
        self.fade.setDuration(145)
        self.fade.setStartValue(.65)
        self.fade.setEndValue(1.0)
        self.fade.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.status = label("Demo ready" if demo else "Ready")
        self.progress = QProgressBar()
        self.progress.setFixedHeight(5)
        self.progress.setRange(0,0)
        self.progress.hide()
        main.addWidget(self.progress)
        main.addWidget(self.status)
        self.build_dashboard()
        self.build_scan(modules)
        self.build_cases()
        self.build_detail()
        layout = self.page()
        self.host = QLineEdit()
        self.host.setPlaceholderText("Filter observed hosts or SHA-256")
        self.host.returnPressed.connect(self.refresh)
        row(layout,self.host,button("Filter",self.refresh),button("CSV",lambda:self.export("csv")),button("JSON",lambda:self.export("json")))
        layout.addWidget(label("Double-click an indicator to see its cases. Shared values may be benign."))
        self.iocs = table(("Kind","Indicator","Cases"),1)
        self.iocs.cellDoubleClicked.connect(lambda i,j:self.find(self.iocs.item(i,1).text()))
        layout.addWidget(self.iocs)
        layout = self.page()
        self.signatures = label("")
        self.signatures.setWordWrap(True)
        layout.addWidget(self.signatures)
        self.tools = table(("Engine","Availability"))
        layout.addWidget(self.tools)
        self.importer = None
        self.build_openvas()
        self.go(0)

    def build_openvas(self):
        layout = self.page()
        self.reports = QComboBox()
        self.reports.setMinimumContentsLength(28)
        self.reports.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.import_btn = button("Import CSV Results",self.import_report,"primary")
        self.import_btn.setEnabled(not self.demo)
        row(layout,label("Imported UTC"),self.reports,self.import_btn).setStretch(1,1)
        self.gb_query = QLineEdit()
        self.gb_query.setPlaceholderText("IP, hostname, port, NVT or CVE")
        self.gb_band = QComboBox()
        self.gb_band.addItems(["All bands",*greenbone.LEVELS])
        self.gb_query.returnPressed.connect(self.filter_report)
        self.gb_band.currentIndexChanged.connect(lambda _:self.filter_report())
        self.reports.currentIndexChanged.connect(lambda _:self.filter_report())
        row(layout,self.gb_query,self.gb_band,button("Filter",self.filter_report))
        self.gb_total = label("","caption")
        layout.addWidget(self.gb_total)
        self.gb_table = table(("#","Band","CVSS","Host","Port","Finding","CVE"),5)
        for col,width in ((3,180),(6,140)):
            self.gb_table.horizontalHeader().setSectionResizeMode(col,QHeaderView.ResizeMode.Fixed)
            self.gb_table.setColumnWidth(col,width)
        self.gb_table.itemSelectionChanged.connect(self.show_finding)
        layout.addWidget(self.gb_table,1)
        self.prev = button("Previous",lambda:self.filter_report(self.offset-100))
        self.next_page = button("Next",lambda:self.filter_report(self.offset+100))
        row(layout,label("Select a row for the reported solution. Sorting applies to this page."),None,self.prev,self.next_page)
        self.gb_text = QPlainTextEdit()
        self.gb_text.setReadOnly(True)
        self.gb_text.setMaximumHeight(148)
        layout.addWidget(self.gb_text)
        self.offset = 0
        if self.demo:
            greenbone.ingest(self.root,greenbone.DEMO,"DEMO - Synthetic results.csv")

    def import_report(self):
        if self.demo or self.importer is not None:
            return
        path,_ = QFileDialog.getOpenFileName(self,"Greenbone CSV Results","","CSV (*.csv *.CSV)")
        if not path:
            return
        self.import_btn.setEnabled(False)
        self.status.setText("Importing local Greenbone report …")
        self.importer = ImportReport(self.root,Path(path))
        self.importer.finished.connect(self.report_finished)
        self.importer.start()

    def report_finished(self):
        job,self.importer = self.importer,None
        self.import_btn.setEnabled(True)
        job.deleteLater()
        if job.failure:
            self.status.setText("Import failed: "+job.failure)
            return
        self.gb_query.clear()
        self.gb_band.setCurrentIndex(0)
        self.status.setText("Report imported" if job.added else "Identical report already indexed")
        self.load_reports(job.digest)

    def load_reports(self,preferred=None):
        rows = greenbone.reports(self.root)
        digest = preferred or self.reports.currentData()
        self.reports.blockSignals(True)
        self.reports.clear()
        for key,stamp,name,n in rows:
            self.reports.addItem(f"{stamp[:16].replace('T',' ')}   /   {name}   /   {n} rows   /   {key[:8]}",key)
        if rows:
            self.reports.setCurrentIndex(max(0,self.reports.findData(digest)))
        self.reports.blockSignals(False)
        self.filter_report()

    def filter_report(self,offset=0):
        self.offset = max(0,offset)
        self.gb_text.clear()
        self.gb_table.setRowCount(0)
        self.prev.setEnabled(False)
        self.next_page.setEnabled(False)
        digest = self.reports.currentData()
        if not digest:
            self.gb_total.setText("Import a Greenbone CSV Results export to begin.")
            self.gb_text.setPlainText("Local snapshots only. No scanner connection or credentials required.")
            return
        band = self.gb_band.currentText() if self.gb_band.currentIndex() else ""
        try:
            counts,rows = greenbone.results(self.root,digest,self.gb_query.text(),band,self.offset)
        except sqlite3.Error as exc:
            self.status.setText(str(exc))
            return
        n,hosts,critical,high = counts
        self.gb_total.setText(f"{n} results    /    {hosts} hosts    /    {critical} critical    /    {high} high    /    Page {1+self.offset//100}")
        self.prev.setEnabled(self.offset>0)
        self.next_page.setEnabled(self.offset+100<n)
        fill(self.gb_table,[(i,b,"—" if s is None else str(s),ip+("  "+host if host and host!=ip else ""),
                             port,title,cves[:100]) for i,b,s,ip,host,port,title,cves in rows])
        self.gb_text.setPlainText("CVSS bands: Critical 9+, High 7+, Medium 4+, Low above 0. Source severity used if score is absent. Counts reflect the selected export and filters.")

    def show_finding(self):
        row_id = self.gb_table.currentRow()
        if row_id<0 or not self.gb_table.item(row_id,0):
            return
        number = int(self.gb_table.item(row_id,0).text())
        result = greenbone.detail(self.root,self.reports.currentData(),number)
        if result:
            title,original,cves,solution = result
            self.gb_text.setPlainText(f"{title}\nSource severity: {original or '—'}\n{cves}\n\n{solution or 'No solution supplied in this report.'}")

    def page(self):
        widget = QWidget()
        self.stack.addWidget(widget)
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0,0,0,0)
        layout.setSpacing(12)
        return layout

    def build_dashboard(self):
        layout = self.page()
        cards = row(layout)
        self.metrics = []
        for title, color in zip(("Indexed cases","Detections","Incomplete","Open work"),
                                ("#89d9ff","#ff8294","#f4c77c","#70dbbd")):
            card = QPushButton()
            card.setObjectName("panel")
            card.setMinimumHeight(94)
            card.setCursor(Qt.CursorShape.PointingHandCursor)
            card.setAccessibleName(title)
            card.setStyleSheet("QPushButton:hover {border:1px solid #74cfff}")
            card.setToolTip("Filter cases: "+title)
            card.clicked.connect(lambda checked=False,i=len(self.metrics):self.find("",i))
            box = QVBoxLayout(card)
            box.setContentsMargins(16,12,16,12)
            box.addWidget(label(title))
            number = label("0","number")
            number.setStyleSheet("color:"+color)
            self.metrics.append(number)
            box.addWidget(number)
            cards.addWidget(card,1)
        self.trend,self.ring = Graphic("trend"),Graphic("verdict")
        self.ring.setMinimumWidth(300)
        charts = row(layout)
        charts.addWidget(self.trend,3)
        charts.addWidget(self.ring,2)
        self.top = table(("Frequent indicators","Cases"))
        self.top.setFixedHeight(172)
        self.top.setMinimumWidth(210)
        self.top.verticalHeader().setMinimumSectionSize(24)
        self.top.verticalHeader().setDefaultSectionSize(25)
        self.top.cellDoubleClicked.connect(lambda i,j:self.find(self.top.item(i,0).text()))
        charts.addWidget(self.top,2)
        self.month = QComboBox()
        now = datetime.now(timezone.utc)
        for offset in range(24):
            year,m = divmod(now.year*12+now.month-1-offset,12)
            self.month.addItem(f"{year}-{m+1:02}")
        row(layout,label("Recent investigations","caption"),None,button("OpenVAS",lambda:self.go(6)),self.month,button("Monthly PDF",lambda:self.export("pdf")))
        self.recent = table(self.columns,1)
        self.recent.cellDoubleClicked.connect(lambda i,j:self.open_case(self.recent.item(i,0).text()))
        layout.addWidget(self.recent,1)
        layout.addWidget(label("Double-click a row to inspect evidence. Priority is a heuristic, not a probability."))

    def build_scan(self, modules):
        layout = self.page()
        self.module, self.profile = QComboBox(),QComboBox()
        self.module.addItems(list(modules))
        self.module.setCurrentText("email" if self.demo else "file")
        if self.demo:
            row(layout,label("Synthetic scenario"),self.module,None)
            layout.addWidget(label("Select a module to simulate an investigation. No real files are read.","caption"))
            layout.addStretch()
            self.start = button("Simulate analysis",self.scan,"primary")
            layout.addWidget(self.start)
            return
        self.profile.addItems(["quick","deep"])
        self.recursive = QCheckBox("Recursive")
        row(layout,label("Module"),self.module,None,label("Batch profile"),self.profile,self.recursive)
        def update(name):
            self.profile.setEnabled(name=="batch")
            self.recursive.setEnabled(name=="batch")
        self.module.currentTextChanged.connect(update)
        update(self.module.currentText())
        drop = label("Drop a file or folder here","drop")
        drop.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(drop,1)
        self.source = QLineEdit()
        self.source.setPlaceholderText("Local path")
        row(layout,self.source,button("Browse",self.browse))
        layout.addWidget(label("Single files use all module checks. Batch Deep adds ClamAV and format checks."))
        self.start = button("Run analysis",self.scan,"primary")
        row(layout,label("Review the selected module before running."),None,self.start)

    def build_cases(self):
        layout = self.page()
        self.query = QLineEdit()
        self.query.setPlaceholderText("Case ID, module, verdict, exact host or SHA-256")
        self.query.returnPressed.connect(self.refresh)
        self.filter = QComboBox()
        self.filter.addItems(["All statuses",*model.STATES])
        self.filter.currentIndexChanged.connect(lambda _:self.refresh())
        self.scope = QComboBox()
        self.scope.addItems(["All cases","Detections","Incomplete","Open work"])
        self.scope.currentIndexChanged.connect(lambda _:self.refresh())
        self.query.setPlaceholderText("ID, file, analyst, module, verdict, host or SHA-256")
        row(layout,self.query,self.scope,self.filter,button("Search",self.refresh))
        self.listing = table(self.columns,1)
        self.listing.cellDoubleClicked.connect(lambda i,j:self.open_case(self.listing.item(i,0).text()))
        layout.addWidget(self.listing)
        layout.addWidget(label("Latest 200 matches. Double-click to investigate."))

    def build_detail(self):
        layout = self.page()
        self.case_title = label("Select a case from the dashboard.","caption")
        self.score = Graphic("score")
        row(layout,self.score,self.case_title,None,label("Priority / 100"))
        self.tabs = QTabWidget()
        self.details = []
        for name in ("Overview","Evidence","Timeline"):
            if name == "Evidence":
                text = QTreeWidget()
                text.setHeaderLabels(["Check / output","Status"])
                text.setWordWrap(True)
                text.header().setStretchLastSection(False)
                text.header().setSectionResizeMode(0,QHeaderView.ResizeMode.Stretch)
                text.header().setSectionResizeMode(1,QHeaderView.ResizeMode.ResizeToContents)
            else:
                text = QPlainTextEdit()
                text.setReadOnly(True)
            self.tabs.addTab(text,name)
            self.details.append(text)
        self.note = QPlainTextEdit()
        self.note.setPlaceholderText("Local analyst notes (4000 characters max)")
        self.tabs.addTab(self.note,"Notes")
        self.note.textChanged.connect(self.mark_dirty)
        layout.addWidget(self.tabs)
        self.state = QComboBox()
        self.state.addItems(list(model.STATES))
        self.state.currentTextChanged.connect(self.mark_dirty)
        self.dirty = False
        self.save_btn = button("Save review",self.save,"primary")
        self.pdf_btn = button("Open PDF",self.pdf)
        self.owner = QLineEdit()
        self.owner.setPlaceholderText("Assigned analyst")
        self.owner.setMaxLength(64)
        self.owner.textChanged.connect(self.mark_dirty)
        row(layout,self.state,self.owner,self.save_btn,None,self.pdf_btn)
        self.reset_detail()

    def mark_dirty(self,*args):
        self.dirty = bool(self.cid)

    def reset_detail(self):
        self.cid = None
        self.dirty = False
        self.case_title.setText("Select a case from the dashboard.")
        self.score.bind([])
        for view in self.details:
            view.clear()
        self.note.clear()
        self.owner.clear()
        for obj in (self.note,self.state,self.owner,self.save_btn,self.pdf_btn):
            obj.setEnabled(False)

    def confirm(self):
        return not self.dirty or QMessageBox.question(self,"Unsaved review",
            "Discard unsaved status and notes?") == QMessageBox.StandardButton.Yes

    def go(self,index):
        for i,btn in enumerate(self.buttons):
            btn.setChecked(i==index)
        self.title.setText(self.pages[index])
        self.stack.setCurrentIndex(index)
        self.fade.stop()
        self.fade.start()
        self.refresh()

    def reload_page(self):
        if self.stack.currentIndex() == 3 and self.cid:
            self.open_case(self.cid)
        else:
            self.refresh()

    def refresh(self):
        try:
            index = self.stack.currentIndex()
            if index == 0:
                metrics, counts = model.dashboard(self.root)
                for obj, value in zip(self.metrics,metrics):
                    obj.setText(str(value))
                trend,verdicts = model.trends(self.root)
                self.trend.bind(trend)
                self.ring.bind(verdicts)
                fill(self.top,[(value,n) for _,value,n in model.indicators(self.root,limit=5)])
                self.populate(self.recent,model.records(self.root,limit=12))
            elif index == 2:
                status = self.filter.currentText() if self.filter.currentIndex() else ""
                self.populate(self.listing,model.records(self.root,self.query.text(),status,scope=self.scope.currentIndex()))
            elif index == 4:
                fill(self.iocs,model.indicators(self.root,self.host.text()))
            elif index == 5:
                if self.demo:
                    rows = [(n,"available") for n in doctor.CORE]
                    msg = "Simulated health data only"
                else:
                    rows, msg = doctor.inspect()
                self.signatures.setText("ClamAV  /  "+msg)
                fill(self.tools,rows)
            elif index == 6:
                self.load_reports()
        except (sqlite3.Error,OSError,ValueError) as exc:
            self.status.setText(str(exc))

    def populate(self,widget,items):
        fill(widget,[(cid,filename or "—",f"{cid[3:7]}-{cid[7:9]}-{cid[9:11]} {cid[12:14]}:{cid[14:16]}",
                      owner or "—",name.upper(),verdict,str(score)+"/100","Complete" if done else "Incomplete",state)
                     for cid,name,verdict,score,done,state,filename,owner in items])
        widget.horizontalHeader().setMinimumSectionSize(88)
        widget.horizontalHeader().setSectionResizeMode(1,QHeaderView.ResizeMode.Stretch)
        widget.horizontalHeader().setSectionResizeMode(7,QHeaderView.ResizeMode.Fixed)
        widget.setColumnWidth(7,116)
        widget.horizontalHeader().setSectionResizeMode(8,QHeaderView.ResizeMode.Fixed)
        widget.setColumnWidth(8,130)
        for i in range(widget.rowCount()):
            for j in (0,1,3):
                cell = widget.item(i,j)
                cell.setToolTip(cell.text().replace("&","&amp;").replace("<","&lt;"))

    def export(self,fmt):
        try:
            month = self.month.currentText().replace("-","")
            title = "monthly-"+month if fmt=="pdf" else "indicators"
            filename = ("demo-" if self.demo else "athena-")+title+"."+fmt
            selected,_ = QFileDialog.getSaveFileName(self,"Export locally",filename,fmt.upper()+" (*."+fmt+")")
            if not selected:
                return
            path = Path(selected)
            if path.suffix.lower()!="."+fmt or path.resolve().is_relative_to(self.root.resolve()):
                raise ValueError("Use the requested extension outside the case store")
            data = exports.report(self.root,month,self.demo) if fmt=="pdf" else exports.iocs(self.root,self.host.text(),fmt,self.demo)
            exports.save(path,data)
            self.status.setText("Exported "+path.name)
        except (OSError,ValueError,sqlite3.Error,ImportError) as exc:
            self.status.setText(str(exc))

    def find(self,value,scope=0):
        self.scope.setCurrentIndex(scope)
        self.query.setText(value)
        self.filter.setCurrentIndex(0)
        self.go(2)

    def open_case(self,cid):
        if not self.confirm():
            return
        self.reset_detail()
        self.go(3)
        try:
            meta,data,pdf = model.evidence(self.root,cid)
            state,note,updated = model.review(self.root,cid)
            self.expected = updated
            self.owner.setText(model.assignment(self.root,cid))
            links = history.related(self.root,cid)
            summary = [data["file"],"",*data["observations"],"","Related cases"]
            summary.extend(f"{other}    {n} shared" for other,n in links)
            if not links:
                summary.append("No shared indicators")
            summary.extend(["","Observed indicators"])
            summary.extend(f"{k}    {v}" for k,v in data.get("indicators",[])[:200])
            self.details[0].setPlainText("\n".join(summary))
            self.score.bind([("Priority",data["priority"]["score"])] if "priority" in data else [])
            for name,check in list(data["checks"].items())[:100]:
                parent = QTreeWidgetItem(self.details[1],[name,check["status"]])
                output = check["output"]
                QTreeWidgetItem(parent,[output[:5000]+(" …" if len(output)>5000 else ""),""])
                parent.setExpanded(check["status"] in ("review","detected","incomplete"))
            if len(data["checks"])>100:
                QTreeWidgetItem(self.details[1],["First 100 checks shown. See report for remaining checks."])
            self.details[2].setPlainText("UTC\n\nStarted     "+meta["started_utc"]+
                "\nFinished    "+meta["finished_utc"]+"\nLast review "+(updated or "Pending"))
            for stamp,actor,state_at,owner,changed in model.timeline(self.root,cid):
                self.details[2].appendPlainText(f"{stamp}  {actor}  /  {state_at}  /  {owner or 'Unassigned'}"+("  /  Note changed" if changed else ""))
            self.case_title.setText(cid+"    /    "+meta["module"].upper()+"    /    Local hashes verified")
            self.tabs.setCurrentIndex(0)
            self.state.setCurrentText(state)
            self.note.setPlainText(note)
            self.cid = cid
            for obj in (self.note,self.state,self.owner,self.save_btn):
                obj.setEnabled(True)
            self.pdf_btn.setEnabled(bool(pdf))
        except (OSError,ValueError,TypeError,KeyError,AttributeError,sqlite3.Error) as exc:
            self.reset_detail()
            self.details[0].setPlainText(str(exc))
            self.tabs.setCurrentIndex(0)

    def save(self):
        try:
            model.review(self.root,self.cid,(self.state.currentText(),self.note.toPlainText()),
                         owner=self.owner.text(),expected=self.expected,actor="Demo" if self.demo else None)
            self.dirty = False
            self.open_case(self.cid)
            self.status.setText("Review saved locally")
        except (ValueError,OSError,sqlite3.Error) as exc:
            self.status.setText(str(exc))

    def pdf(self):
        try:
            _,_,path = model.evidence(self.root,self.cid)
            if not path or not QDesktopServices.openUrl(QUrl.fromLocalFile(str(path))):
                self.status.setText("PDF viewer unavailable")
        except (ValueError,OSError,KeyError,TypeError) as exc:
            self.status.setText(str(exc))

    def browse(self):
        if self.module.currentText()=="batch":
            path = QFileDialog.getExistingDirectory(self,"Select folder")
        else:
            path,_ = QFileDialog.getOpenFileName(self,"Select file")
        if path:
            self.source.setText(path)
            if self.module.currentText()=="file":
                self.module.setCurrentText(model.suggest(Path(path)))

    def dragEnterEvent(self,event):
        if self.demo:
            return
        urls = event.mimeData().urls()
        if len(urls)==1 and urls[0].isLocalFile():
            event.acceptProposedAction()

    def dropEvent(self,event):
        if self.demo:
            return
        urls = event.mimeData().urls()
        if len(urls)==1 and urls[0].isLocalFile():
            path = Path(urls[0].toLocalFile())
            self.source.setText(str(path))
            self.module.setCurrentText(model.suggest(path))
            self.go(1)
            event.acceptProposedAction()

    def scan(self):
        if self.job is not None:
            return
        name = self.module.currentText()
        if self.demo:
            paths = []
            try:
                training.simulate(self.root,name,paths.append)
            except (OSError,ValueError,sqlite3.Error) as exc:
                self.status.setText(str(exc))
                return
            self.open_case(paths[0].parent.name)
            return
        try:
            args = model.arguments(name,self.source.text(),self.profile.currentText(),self.recursive.isChecked())
        except (ValueError,OSError) as exc:
            self.status.setText(str(exc))
            return
        self.start.setEnabled(False)
        self.progress.show()
        self.status.setText("Running "+name.upper()+" …")
        self.job = Scan(self.runner,name,args)
        self.job.finished.connect(self.finished)
        self.job.start()

    def finished(self):
        job,self.job = self.job,None
        self.progress.hide()
        self.start.setEnabled(True)
        self.status.setText(job.failure or "Analysis finished")
        if not job.failure:
            self.open_case(job.output[0].parent.name)
        job.deleteLater()

    def closeEvent(self,event):
        if self.importer is not None or self.job is not None:
            self.status.setText("Wait for the running analysis before closing.")
            event.ignore()
        elif not self.confirm():
            event.ignore()
        else:
            event.accept()


def launch(run_module, modules, demo=False):
    app = QApplication.instance() or QApplication(["Athena Defense"])
    app.setStyle("Fusion")
    if demo:
        with tempfile.TemporaryDirectory(prefix="athena-training-") as tmp:
            root = Path(tmp)/"cases"
            training.seed(root)
            window = Console(None,modules,root,demo=True)
            window.showMaximized()
            return app.exec()
    window = Console(run_module,modules)
    window.showMaximized()
    return app.exec()
