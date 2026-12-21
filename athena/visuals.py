"""Native Qt vector graphics for the analyst console."""
from PySide6.QtCore import Qt, QRectF, QPointF
from PySide6.QtGui import QColor, QPainter, QPen, QPainterPath, QLinearGradient, QPixmap, QIcon
from PySide6.QtWidgets import QWidget, QStyledItemDelegate, QStyle

BLUE = "#74cfff"
MINT = "#5cdaba"
AMBER = "#ffca76"
RED = "#ff8099"
DIM = "#9caec9"
COLORS = {"Critical":RED,"High":AMBER,"Medium":"#b9a2ff","Low":BLUE,"Info":MINT,"NO ALERT":MINT,"DETECTED":RED,"REVIEW":AMBER,"UNRESOLVED":"#b9a2ff",
          "Complete":MINT,"Incomplete":AMBER,"Open":BLUE,"Closed":MINT,"Investigating":"#b9a2ff",
          "available":MINT,"missing":RED}
CENTER = Qt.AlignmentFlag.AlignCenter
AA = QPainter.RenderHint.Antialiasing


def icon(index):
    pix = QPixmap(48,48)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(AA)
    p.scale(2,2)
    p.setPen(QPen(QColor(BLUE),1.7))
    if index == 0:
        for x in (3,14):
            for y in (3,14):
                p.drawRoundedRect(QRectF(x,y,7,7),1,1)
    elif index == 1:
        p.drawEllipse(3,3,18,18)
        p.drawLine(7,12,17,12)
        p.drawLine(12,7,12,17)
    elif index == 2:
        p.drawRoundedRect(QRectF(2,7,20,13),2,2)
        p.drawLine(3,7,3,4)
        p.drawLine(3,4,10,4)
        p.drawLine(10,4,13,7)
    elif index == 3:
        p.drawEllipse(3,3,13,13)
        p.drawLine(14,14,21,21)
    elif index == 4:
        for x,y in ((5,12),(18,5),(18,19)):
            p.drawEllipse(QPointF(x,y),2.8,2.8)
        p.drawLine(8,11,15,6)
        p.drawLine(8,13,15,18)
    elif index == 5:
        for x,y,u,v in ((1,12,6,12),(6,12,10,4),(10,4,14,20),(14,20,18,12),(18,12,23,12)):
            p.drawLine(x,y,u,v)
    else:
        path = QPainterPath(QPointF(12,2))
        for x,y in ((21,6),(19,16),(12,22),(5,16),(3,6),(12,2)):
            path.lineTo(x,y)
        p.drawPath(path)
        p.drawLine(8,15,12,7)
        p.drawLine(12,7,16,15)
        p.drawLine(10,12,14,12)
    p.end()
    return QIcon(pix)


class Badge(QStyledItemDelegate):
    def paint(self,p,opt,index):
        value = str(index.data())
        if value.endswith("/100") and value[:-4].isdigit():
            super().paint(p,opt,index)
            score = int(value[:-4])
            strip = opt.rect.adjusted(6,opt.rect.height()-6,-6,-3)
            p.fillRect(strip,QColor("#35465d"))
            strip.setWidth(int(strip.width()*min(score,100)/100))
            p.fillRect(strip,QColor(RED if score>=70 else AMBER if score>=25 else BLUE))
            return
        if value not in COLORS:
            return super().paint(p,opt,index)
        p.save()
        p.setRenderHint(AA)
        if opt.state & QStyle.StateFlag.State_Selected:
            p.fillRect(opt.rect,QColor("#27476b"))
        tint = QColor(COLORS[value])
        rect = QRectF(opt.rect).adjusted(3,6,-3,-6)
        tint.setAlpha(32)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(tint)
        p.drawRoundedRect(rect,6,6)
        p.setPen(QColor(COLORS[value]))
        p.drawText(rect,CENTER,value)
        p.restore()


class Graphic(QWidget):
    def __init__(self, mode):
        super().__init__()
        self.mode = mode
        self.values = []
        if mode=="score":
            self.setFixedSize(78,78)
        else:
            self.setFixedHeight(172)

    def bind(self,values):
        self.values = values
        self.setToolTip("\n".join(f"{key}   {value}" for key,value in values))
        self.update()

    def paintEvent(self,event):
        p = QPainter(self)
        try:
            p.setRenderHint(AA)
            if self.mode != "score":
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QColor("#182337"))
                p.drawRoundedRect(QRectF(self.rect()),12,12)
                p.setPen(QColor("#dce7fa"))
                title = "Analysis volume   /   14 days UTC" if self.mode=="trend" else "Verdicts   /   All cases"
                p.drawText(16,25,title)
            if self.mode=="trend":
                self.trend(p)
            else:
                self.ring(p)
        finally:
            p.end()

    def trend(self,p):
        w = self.width()
        top = max((v for _,v in self.values),default=0)
        if not top:
            p.setPen(QColor(DIM))
            p.drawText(self.rect(),CENTER,"No indexed analyses in this period")
            return
        for y in (47,90,133):
            p.setPen(QColor("#30425b"))
            p.drawLine(35,y,w-18,y)
        p.setPen(QColor(DIM))
        p.drawText(9,51,str(top))
        p.drawText(14,137,"0")
        curve = QPainterPath()
        points = []
        for i,(day,n) in enumerate(self.values):
            x = 35+(w-53)*i/max(1,len(self.values)-1)
            y = 133-86*n/top
            points.append(QPointF(x,y))
            if i:
                curve.lineTo(x,y)
            else:
                curve.moveTo(x,y)
            if i in (0,4,9,13):
                p.drawText(QRectF(x-24,142,48,20),CENTER,day)
        area = QPainterPath()
        area.moveTo(points[0])
        for pt in points[1:]:
            area.lineTo(pt)
        area.lineTo(w-18,133)
        area.lineTo(35,133)
        area.closeSubpath()
        grad = QLinearGradient(0,43,0,133)
        grad.setColorAt(0,QColor(70,170,255,110))
        grad.setColorAt(1,QColor(70,170,255,4))
        p.fillPath(area,grad)
        p.setPen(QPen(QColor(BLUE),2))
        p.drawPath(curve)
        p.setBrush(QColor("#182337"))
        for pt in points:
            p.drawEllipse(pt,3,3)

    def ring(self,p):
        score = self.mode=="score"
        rect = QRectF(8,8,62,62) if score else QRectF(21,51,98,98)
        total = sum(v for _,v in self.values)
        width = 6 if score else 11
        p.setPen(QPen(QColor("#30415b"),width))
        p.drawEllipse(rect)
        start = 90*16
        for i,(key,value) in enumerate(self.values):
            color = (RED if total>=70 else AMBER if total>=25 else BLUE) if score else COLORS.get(key,DIM)
            span = round(5760*value/(100 if score else max(1,total)))
            p.setPen(QPen(QColor(color),width))
            p.drawArc(rect,start,-span)
            start -= span
            if not score:
                p.setPen(QColor(color))
                p.drawText(144,64+i*26,key)
                p.drawText(QRectF(self.width()-68,46+i*26,52,24),
                           Qt.AlignmentFlag.AlignRight|Qt.AlignmentFlag.AlignVCenter,str(value))
        p.setPen(QColor("#edf6ff"))
        font = p.font()
        font.setBold(True)
        font.setPixelSize(18 if score else 23)
        p.setFont(font)
        p.drawText(rect,CENTER,str(total) if self.values or not score else "–")
