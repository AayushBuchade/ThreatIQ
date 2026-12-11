"""One-pass improvement of ThreatIQ_Final.pptx -> ThreatIQ_Final_Improved.pptx."""
import copy
import math
import os

from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LABEL_POSITION, XL_LEGEND_POSITION
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.text.text import _Paragraph
from pptx.util import Emu, Pt

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(BASE, "ThreatIQ_Final.pptx")
DST = os.path.join(BASE, "ThreatIQ_Final_Improved.pptx")

A = qn("a:p")[:-2] + "}"
FONT = "Times New Roman"
GREEN = "1E6B33"
RED = "B00020"
CREAM = "FFEED9"

PRS = Presentation(SRC)
SL = PRS.slides


# ---------------------------------------------------------------- helpers
def shape(slide, sid):
    for sh in slide.shapes:
        if sh.shape_id == sid:
            return sh
    raise KeyError(sid)


def _has_bullet(p_el):
    pPr = p_el.find(A + "pPr")
    if pPr is None:
        return False
    return any(pPr.find(A + t) is not None for t in ("buChar", "buAutoNum", "buBlip"))


def _template(tf, want_bullet, idx=None):
    if idx is not None and 0 <= idx < len(tf.paragraphs):
        return copy.deepcopy(tf.paragraphs[idx]._p)
    for p in tf.paragraphs:
        if _has_bullet(p._p) == want_bullet:
            return copy.deepcopy(p._p)
    p = copy.deepcopy(tf.paragraphs[0]._p)
    pPr = p.find(A + "pPr")
    if pPr is not None:
        for tag in ("buChar", "buAutoNum", "buBlip", "buFont", "buSzPct", "buClr"):
            el = pPr.find(A + tag)
            if el is not None:
                pPr.remove(el)
        if not want_bullet:
            pPr.set("marL", "0")
            pPr.set("indent", "0")
    return p


def _run_model(p_el):
    r = p_el.find(A + "r")
    return r.find(A + "rPr") if r is not None else None


def _add_run(para, text, bold, model, pt, url=None, italic=None, color=None):
    r = para.add_run()
    if model is not None:
        r._r.insert(0, copy.deepcopy(model))
    rPr = r._r.find(A + "rPr")
    if rPr is None:
        rPr = r._r.makeelement(A + "rPr", {})
        r._r.insert(0, rPr)
    if bold is not None:
        rPr.set("b", "1" if bold else "0")
    if italic:
        rPr.set("i", "1")
    if pt:
        rPr.set("sz", str(int(round(pt * 100))))
    if rPr.find(A + "latin") is None:
        rPr.append(rPr.makeelement(A + "latin", {"typeface": FONT}))
    r.text = text
    if color:
        r.font.color.rgb = RGBColor.from_string(color)
    if url:
        r.hyperlink.address = url
        r.font.color.rgb = RGBColor(0, 0, 0)
        r.font.underline = False
    return r


def _est(blocks, width_emu, pt):
    usable = width_emu / 914400.0 - 0.22
    cpl = max(10, int(usable * 72.0 / (pt * 0.47)))
    lines, spc = 0.0, 0.0
    for b in blocks:
        txt = "".join(r[0] for r in b["runs"]).replace("\n", " ")
        lines += max(1, math.ceil(len(txt) / cpl))
        spc += b.get("spc", 0)
    return (lines * pt * 1.26 + spc) / 72.0


def rebuild(sh, blocks, max_pt=18, min_pt=10, plain_t=None, bullet_t=None,
            max_h=None, pt=None, align=None):
    tf = sh.text_frame
    tf.word_wrap = True
    tpl_plain = _template(tf, False, plain_t)
    tpl_bul = _template(tf, True, bullet_t)
    if pt is None:
        avail = (max_h if max_h else sh.height) / 914400.0 - 0.10
        pt = min_pt
        for cand in range(int(max_pt), int(min_pt) - 1, -1):
            if _est(blocks, sh.width, cand) <= avail:
                pt = cand
                break
    for p in tf._txBody.findall(A + "p"):
        tf._txBody.remove(p)
    for b in blocks:
        tpl = tpl_bul if b["kind"] == "bullet" else tpl_plain
        el = copy.deepcopy(tpl)
        for child in list(el):
            if child.tag in (A + "r", A + "br", A + "fld"):
                el.remove(child)
        model = _run_model(tpl)
        tf._txBody.append(el)
        para = _Paragraph(el, tf)
        if b.get("spc") is not None:
            try:
                para.space_before = Pt(b["spc"])
            except Exception:
                pass
        if b.get("ls") is not None:
            try:
                para.line_spacing = b["ls"]
            except Exception:
                pass
        al = b.get("align", align)
        if al is not None:
            para.alignment = al
        for run in b["runs"]:
            text, bold = run[0], run[1]
            url = run[2] if len(run) > 2 else None
            italic = run[3] if len(run) > 3 else None
            for k, part in enumerate(text.split("\n")):
                if k:
                    para.add_line_break()
                if part:
                    _add_run(para, part, bold, model, b.get("size", pt), url, italic)
    return pt


def H(t, spc=0):
    return {"kind": "plain", "runs": [(t, True)], "spc": spc}


def B(items, spc=0):
    return [{"kind": "bullet", "runs": [(t, False)], "spc": spc} for t in items]


def P(t, bold=False, spc=0, size=None):
    b = {"kind": "plain", "runs": [(t, bold)], "spc": spc}
    if size:
        b["size"] = size
    return b


def BLANK(spc=0):
    return {"kind": "plain", "runs": [("", False)], "spc": spc}


PAL = {
    "blue": ("DEEBF7", "2E75B6"),
    "yellow": ("FFF2CC", "BF9000"),
    "green": ("E2EFDA", "548235"),
    "red": ("FBE5E5", "C00000"),
    "orange": ("FCE4D6", "C55A11"),
    "purple": ("E9E1F2", "7030A0"),
    "gray": ("F2F2F2", "7F7F7F"),
}


def style(sh, fill, line, lw=12700, radius=None):
    sh.shadow.inherit = False
    if radius is not None:
        try:
            sh.adjustments[0] = radius
        except Exception:
            pass
    if fill is None:
        sh.fill.background()
    else:
        sh.fill.solid()
        sh.fill.fore_color.rgb = RGBColor.from_string(fill)
    if line is None:
        sh.line.fill.background()
    else:
        sh.line.color.rgb = RGBColor.from_string(line)
        sh.line.width = Emu(lw)


def text_in(sh, title, sub=None, pt=9, sub_pt=None, bold=True, color="000000",
            align=PP_ALIGN.CENTER):
    tf = sh.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = Emu(30000)
    tf.margin_right = Emu(30000)
    tf.margin_top = Emu(8000)
    tf.margin_bottom = Emu(8000)
    p = tf.paragraphs[0]
    p.alignment = align
    r = p.add_run()
    r.text = title
    r.font.size = Pt(pt)
    r.font.bold = bold
    r.font.name = FONT
    r.font.color.rgb = RGBColor.from_string(color)
    if sub:
        p2 = tf.add_paragraph()
        p2.alignment = align
        r2 = p2.add_run()
        r2.text = sub
        r2.font.size = Pt(sub_pt or max(6.5, pt - 1.5))
        r2.font.name = FONT
        r2.font.color.rgb = RGBColor.from_string("404040")


def node(slide, x, y, w, h, title, sub=None, color="blue", pt=9,
         kind=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.14):
    fill, line = PAL[color]
    sh = slide.shapes.add_shape(kind, Emu(int(x)), Emu(int(y)), Emu(int(w)), Emu(int(h)))
    if kind == MSO_SHAPE.ROUNDED_RECTANGLE:
        style(sh, fill, line, radius=radius)
    else:
        style(sh, fill, line)
    text_in(sh, title, sub, pt=pt)
    return sh


def arrow(slide, x1, y1, x2, y2, head=True, w=12700):
    c = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Emu(int(x1)), Emu(int(y1)),
                                   Emu(int(x2)), Emu(int(y2)))
    c.line.color.rgb = RGBColor.from_string("404040")
    c.line.width = Emu(w)
    if head:
        ln = c.line._get_or_add_ln()
        ln.append(ln.makeelement(A + "tailEnd", {"type": "triangle", "w": "med", "len": "med"}))
    return c


def tag(slide, x, y, w, h, text, pt=7, color="C00000"):
    tb = slide.shapes.add_textbox(Emu(int(x)), Emu(int(y)), Emu(int(w)), Emu(int(h)))
    tf = tb.text_frame
    tf.word_wrap = False
    tf.margin_left = 0
    tf.margin_right = 0
    tf.margin_top = 0
    tf.margin_bottom = 0
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = text
    r.font.size = Pt(pt)
    r.font.bold = True
    r.font.name = FONT
    r.font.color.rgb = RGBColor.from_string(color)
    return tb


def drop_ge(slide, min_id):
    for sh in list(slide.shapes):
        if sh.shape_id >= min_id:
            sh._element.getparent().remove(sh._element)


def panel(slide, x, y, w, head_h, body_h, title, items, pt=16):
    hd = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Emu(int(x)), Emu(int(y)), Emu(int(w)), Emu(int(head_h)))
    style(hd, CREAM, "000000")
    text_in(hd, title, None, pt=15)
    bd = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Emu(int(x)), Emu(int(y + head_h)),
                                Emu(int(w)), Emu(int(body_h)))
    style(bd, None, "000000")
    rebuild(bd, B(items), pt=pt, bullet_t=None)
    return bd


# ================================================================ SLIDE 1
s1 = SL[0]
rebuild(shape(s1, 10), [
    {"kind": "plain", "runs": [("Cyber Threat Intelligence Platform: ThreatIQ", True)], "size": 28},
    {"kind": "plain", "runs": [("AI-Powered Threat Detection, Email Security and SOC Intelligence", False)],
     "size": 18, "spc": 2},
], pt=24, align=PP_ALIGN.CENTER)
shape(s1, 10).top = Emu(2480000)
shape(s1, 10).height = Emu(1250000)

rebuild(shape(s1, 61), [
    {"kind": "plain", "runs": [("Name of Students:", True)], "size": 24, "spc": 0, "spc_a": 0, "ls": 1.0},
    {"kind": "plain", "runs": [("\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 Aayush Buchade", False)], "size": 22, "spc": 5, "spc_a": 0, "ls": 1.0, "align": PP_ALIGN.LEFT},
    {"kind": "plain", "runs": [("\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 Krishna Maurya", False)], "size": 22, "spc": 0, "spc_a": 0, "ls": 1.0, "align": PP_ALIGN.LEFT},
    {"kind": "plain", "runs": [("\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 Namrata Waidande", False)], "size": 22, "spc": 0, "spc_a": 0, "ls": 1.0, "align": PP_ALIGN.LEFT},
    {"kind": "plain", "runs": [("\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 Yash Das", False)], "size": 22, "spc": 0, "spc_a": 0, "ls": 1.0, "align": PP_ALIGN.LEFT},
], pt=22)
shape(s1, 61).top = Emu(4470000)

rebuild(shape(s1, 62), [
    {"kind": "plain", "runs": [("Under Guidance of ", True)], "size": 24, "spc": 0, "spc_a": 0, "ls": 1.0},
    {"kind": "plain", "runs": [("Prof. Umabharti Yadav", False)], "size": 22, "spc": 5, "spc_a": 0, "ls": 1.0},
], pt=22)
shape(s1, 62).top = Emu(4470000)
shape(s1, 65).top = Emu(3900000)

# ================================================================ SLIDE 2
rebuild(shape(SL[1], 2), [
    {"kind": "bullet", "runs": [
        ("Brief Introduction:\n", True),
        ("ThreatIQ", True),
        (" is a hybrid AI cybersecurity platform that combines machine learning, email "
         "authentication, threat intelligence and Generative AI to detect suspicious emails and "
         "support evidence-based security investigations.", False)]},
    BLANK(6),
    H("Why Important?"),
    {"kind": "bullet", "runs": [("Identifies potential ", False), ("phishing and social engineering threats", True), (".", False)]},
    {"kind": "bullet", "runs": [("Helps users ", False), ("understand suspicious emails", True), (".", False)]},
    {"kind": "bullet", "runs": [("Provides ", False), ("evidence-based security recommendations", True), (".", False)]},
    {"kind": "bullet", "runs": [("Supports ", False), ("cybersecurity monitoring and investigations", True), (".", False)]},
    BLANK(6),
    H("Current Scenario:"),
    {"kind": "bullet", "runs": [("Increasing ", False), ("sophistication of phishing attacks", True), (".", False)]},
    {"kind": "bullet", "runs": [("Limited explanations from ", False), ("traditional security filters", True), (".", False)]},
    {"kind": "bullet", "runs": [("False positives and false negatives in ", False), ("automated detection", True), (".", False)]},
    {"kind": "bullet", "runs": [("Need for ", False), ("integrated, accessible cybersecurity intelligence", True), (".", False)]},
], max_pt=18, plain_t=2, bullet_t=3, max_h=5931290)

# ================================================================ SLIDE 3
s3 = SL[2]
drop_ge(s3, 400)
X0 = 531453
BW, GAP = 1720000, 298730
R1, R2, BH = 1160000, 2680000, 900000
mid1 = R1 + BH // 2
row1 = [
    ("Email Input", "Gmail / Outlook / Manual / EML", "blue"),
    ("Content Extraction", "Headers, body, URLs", "yellow"),
    ("ML Phishing Detection", "TF-IDF + Linear SVM", "green"),
    ("Authentication &\nThreat Intelligence", "SPF, DKIM, DMARC, URL/IP", "orange"),
]
xs = [X0 + i * (BW + GAP) for i in range(4)]
for i, (t, sub, c) in enumerate(row1):
    node(s3, xs[i], R1, BW, BH, t, sub, c, pt=9)
for i in range(3):
    arrow(s3, xs[i] + BW + 10000, mid1, xs[i + 1] - 10000, mid1)
arrow(s3, xs[3] + BW // 2, R1 + BH + 10000, xs[3] + BW // 2, R2 - 10000)

BW2 = 2320000
xs2 = [X0 + (2 - i) * (BW2 + 400000) for i in range(3)]
mid2 = R2 + BH // 2
row2 = [
    ("Evidence Analysis", "Model + authentication evidence", "green"),
    ("AI Investigation Report", "Gemini + local fallback", "purple"),
    ("User Decision", "Understand and act", "blue"),
]
for i, (t, sub, c) in enumerate(row2):
    node(s3, xs2[i], R2, BW2, BH, t, sub, c, pt=9)
for i in range(2):
    arrow(s3, xs2[i] - 10000, mid2, xs2[i + 1] + BW2 + 10000, mid2)

rebuild(shape(s3, 2), [
    P("\u2022 Real-World Applications:", True),
    {"kind": "plain", "runs": [("Corporate email security.", False)]},
    {"kind": "plain", "runs": [("Banking and financial fraud investigation.", False)]},
    {"kind": "plain", "runs": [("Educational institutions.", False)]},
    {"kind": "plain", "runs": [("Personal Gmail and Outlook protection.", False)]},
    {"kind": "plain", "runs": [("Security Operations Centers.", False)]},
    {"kind": "plain", "runs": [("Note: complete authentication analysis requires original email evidence.", False, None, True)],
     "size": 12, "spc": 8},
], max_pt=18, plain_t=0, bullet_t=None, max_h=3400000)

# ================================================================ SLIDE 4
rebuild(shape(SL[3], 11), [
    P("Motivation", True),
    {"kind": "plain", "runs": [("Phishing attacks exploit human trust and deceptive communication, making it "
                                "difficult for ordinary users to distinguish legitimate emails from fraudulent "
                                "ones.", False)], "spc": 12},
    {"kind": "plain", "runs": [("Traditional security systems may classify suspicious messages without adequately "
                                "explaining the underlying evidence. ThreatIQ addresses this challenge by "
                                "integrating machine learning, authentication protocols and contextual AI "
                                "investigation.", False)], "spc": 12},
    {"kind": "plain", "runs": [("Our motivation is to make cybersecurity accessible to non-technical users while "
                                "providing detailed investigation capabilities for security professionals.", False)],
     "spc": 12},
], max_pt=20, plain_t=0, max_h=3800000)

# ================================================================ SLIDES 5-8 (tables)
RATIO = [0.073, 0.180, 0.139, 0.157, 0.151, 0.150, 0.150]
for idx, data_h in ((4, 1180000), (5, 1600000), (6, 1600000), (7, 1600000)):
    s = SL[idx]
    tsh = [sh for sh in s.shapes if sh.has_table][0]
    tbl = tsh.table
    widths = [int(tsh.width * r) for r in RATIO]
    for i, col in enumerate(tbl.columns):
        col.width = Emu(widths[i])
    for ri, row in enumerate(tbl.rows):
        row.height = Emu(430000 if ri == 0 else data_h)
        for ci, cell in enumerate(row.cells):
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.margin_left = Emu(65000)
            cell.margin_right = Emu(55000)
            cell.margin_top = Emu(30000)
            cell.margin_bottom = Emu(30000)
            for p in cell.text_frame.paragraphs:
                p.alignment = PP_ALIGN.CENTER if (ri == 0 or ci == 0) else PP_ALIGN.LEFT
                for r in p.runs:
                    r.font.name = FONT
                    r.font.size = Pt(13)
                    if ri == 0:
                        r.font.bold = True

# ================================================================ SLIDE 9
s9 = SL[8]
drop_ge(s9, 400)
for sh in list(s9.shapes):
    if sh.shape_id == 10:
        sh._element.getparent().remove(sh._element)
panel(s9, 380000, 1330000, 4180000, 430000, 4650000, "Limitations of Existing Systems", [
    "Classification alone cannot establish sender authenticity.",
    "Traditional alerts may lack understandable explanations.",
    "Text classifiers may miss sophisticated social engineering.",
    "Authentication requires reliable original evidence.",
    "Detection and investigation tools may operate independently.",
], pt=16)
panel(s9, 4740000, 1330000, 4180000, 430000, 4650000, "Identified Research Gap", [
    "Integrated phishing detection and authentication.",
    "Explainable AI for ordinary users.",
    "Direct email protection within webmail.",
    "Evidence-grounded AI investigations.",
    "Integration with SOC operations.",
], pt=16)

# ================================================================ SLIDE 10
rebuild(shape(SL[9], 10), [
    {"kind": "bullet", "runs": [("Hybrid phishing detection using ", False), ("TF-IDF and calibrated Linear SVM", True), (".", False)]},
    {"kind": "bullet", "runs": [("Gmail and Outlook browser extension for ", False), ("opened-message analysis", True), (".", False)]},
    {"kind": "bullet", "runs": [("Original EML and email header authentication.", False)]},
    {"kind": "bullet", "runs": [("Suspicious URL and IP intelligence.", False)]},
    {"kind": "bullet", "runs": [("Gemini investigation with an ", False), ("evidence-based local fallback", True), (".", False)]},
    {"kind": "bullet", "runs": [("Unified security monitoring, risk assessment and incident management.", False)]},
    {"kind": "plain", "runs": [("The extension analyses opened messages only; authentication requires separately supplied "
                                "original email evidence.", False, None, True)], "size": 12, "spc": 14},
], max_pt=19, bullet_t=1, max_h=4200000)

# ================================================================ SLIDE 11
s11 = SL[10]
rebuild(shape(s11, 5), [
    P("To develop a hybrid AI cybersecurity platform that identifies potentially malicious emails, "
      "evaluates sender authentication, explains detection evidence and supports security "
      "investigations through an integrated and accessible interface.", False),
], max_pt=18, plain_t=0, max_h=1200329)
rebuild(shape(s11, 3), B([
    "Study phishing attacks and detection approaches.",
    "Develop ML-based phishing classification.",
    "Integrate Gmail and Outlook browser protection.",
    "Evaluate SPF, DKIM and DMARC authentication.",
    "Generate understandable AI investigation reports.",
    "Integrate threat intelligence and SOC operations.",
    "Evaluate classification performance and system reliability.",
]), pt=17, bullet_t=1)

# ================================================================ SLIDE 12
FEATURES = [
    ("1. Live Email Protection", "Browser-based phishing analysis inside opened Gmail and Outlook messages."),
    ("2. Hybrid AI Architecture", "Combines local machine learning, security protocols and Generative AI."),
    ("3. Email Authentication Engine", "Evaluates SPF, DKIM and DMARC using original email evidence."),
    ("4. Explainable AI", "Identifies words and phrases contributing to the phishing prediction."),
    ("5. AI Forensic Investigation", "Explains suspicious indicators, potential consequences and recommended actions."),
    ("6. Dual Report System", "Simple reports for ordinary users and technical reports for SOC analysts."),
    ("7. Unified Cybersecurity Intelligence", "Integrates email security, anomaly detection, threat intelligence, "
                                               "risk assessment and incident management."),
]
rebuild(shape(SL[11], 7), [
    {"kind": "bullet", "runs": [(lead + " \u2014 ", True), (body, False)], "spc": 9}
    for lead, body in FEATURES
], max_pt=16, bullet_t=0, max_h=4200000)

# ================================================================ SLIDE 13
s13 = SL[12]
rebuild(shape(s13, 202), B([
    "Email and EML analysis.",
    "Gmail/Outlook browser extension.",
    "Phishing classification.",
    "SPF, DKIM and DMARC checks.",
    "AI investigation reports.",
    "Security event and incident management.",
]), pt=14, bullet_t=0, max_h=2230000)
rebuild(shape(s13, 204), B([
    "Accurate evidence interpretation.",
    "Responsive performance.",
    "User-friendly reports.",
    "Privacy-aware processing.",
    "Reliable local fallback.",
    "Modular and scalable architecture.",
]), pt=14, bullet_t=0, max_h=2230000)
rebuild(shape(s13, 206), B([
    "Python, FastAPI, Scikit-learn.",
    "React.js, Vite, Tailwind CSS.",
    "PostgreSQL, SQLite, optional Redis.",
    "Gemini API.",
    "dnspython, pyspf, dkimpy.",
    "Chrome Manifest V3.",
    "VirusTotal, AbuseIPDB, NVD.",
    "Docker, GitHub, Pytest.",
]), pt=13, bullet_t=0, max_h=2230000)
rebuild(shape(s13, 208), B([
    "Intel Core i5 / Ryzen 5 recommended.",
    "8 GB RAM; 16 GB preferred for development.",
    "SSD storage.",
    "Internet connectivity for DNS and external APIs.",
    "GPU optional.",
]), pt=14, bullet_t=0, max_h=2230000)

# ================================================================ SLIDE 14
s14 = SL[13]
drop_ge(s14, 400)
rebuild(shape(s14, 302), B([
    "Use Case Diagram: Email users and SOC analysts interact with ThreatIQ.",
    "DFD: Email input flows through classification, authentication and investigation modules.",
    "Activity Diagram: Complete email investigation workflow.",
    "Component Diagram: Browser extension, frontend, backend, ML models, database and APIs.",
]), pt=16, bullet_t=0, max_h=4370000)

FX, FY, FW, FH = 4260000, 1000000, 4470000, 4780000
fr = s14.shapes.add_shape(MSO_SHAPE.RECTANGLE, Emu(FX), Emu(FY), Emu(FW), Emu(FH))
style(fr, None, "333333", 6350)

MX, MW = FX + 60000, 2080000
RX, RW = FX + 2230000, 2120000
CXm, CXr = MX + MW // 2, RX + RW // 2
SM = 8


def mid(y, h):
    return y + h // 2


ov = s14.shapes.add_shape(MSO_SHAPE.OVAL, Emu(CXm - 95000), Emu(1090000), Emu(190000), Emu(190000))
style(ov, "000000", "000000", 6350)
tag(s14, CXm + 135000, 1135000, 620000, 120000, "Start", 7, "000000")

b1 = node(s14, MX, 1330000, MW, 350000, "Open Email / Submit Email / Upload EML", None, "blue", pt=SM)
b2 = node(s14, MX, 1740000, MW, 290000, "Extract Email Content", None, "yellow", pt=SM)
b3 = node(s14, MX, 2090000, MW, 290000, "Run Phishing Classification", None, "green", pt=SM)
d1 = node(s14, MX, 2920000, MW, 500000, "Original Authentication Evidence Available?", None,
          "orange", pt=7, kind=MSO_SHAPE.DIAMOND)
b4 = node(s14, RX, 2960000, RW, 420000, "Evaluate SPF, DKIM and DMARC", None, "green", pt=7)
b5 = node(s14, MX, 3500000, MW, 270000, "Mark Authentication as Not Verified", None, "red", pt=7)
b6 = node(s14, MX, 3850000, MW, 290000, "Inspect URL and Model Evidence", None, "yellow", pt=SM)
b7 = node(s14, MX, 4200000, MW, 300000, "Display Simple Security Report", None, "blue", pt=SM)
d2 = node(s14, MX, 4560000, MW, 400000, "Detailed Investigation Requested?", None,
          "orange", pt=7, kind=MSO_SHAPE.DIAMOND)
b8 = node(s14, RX, 4610000, RW, 300000, "Record Event and Generate AI Report", None, "purple", pt=7)
b9 = node(s14, MX, 5050000, MW, 270000, "Retain Initial Analysis", None, "gray", pt=SM)
en = s14.shapes.add_shape(MSO_SHAPE.OVAL, Emu(CXm - 95000), Emu(5370000), Emu(190000), Emu(190000))
style(en, "FFFFFF", "000000", 25400)
tag(s14, CXm + 135000, 5415000, 620000, 120000, "End", 7, "000000")

arrow(s14, CXm, 1280000, CXm, 1330000 - 8000)
arrow(s14, CXm, 1680000, CXm, 1740000 - 8000)
arrow(s14, CXm, 2030000, CXm, 2090000 - 8000)
arrow(s14, CXm, 2380000, CXm, 2920000 - 8000)
arrow(s14, MX + MW, mid(2960000, 420000), RX - 8000, mid(2960000, 420000))
arrow(s14, CXm, 3420000, CXm, 3500000 - 8000)
arrow(s14, CXm, 3770000, CXm, 3850000 - 8000)
arrow(s14, CXm, 4140000, CXm, 4200000 - 8000)
arrow(s14, CXm, 4500000, CXm, 4560000 - 8000)
arrow(s14, MX + MW, mid(4610000, 300000), RX - 8000, mid(4610000, 300000))
arrow(s14, CXm, 4960000, CXm, 5050000 - 8000)
arrow(s14, CXm, 5320000, CXm, 5370000 - 8000)
arrow(s14, CXr, 3380000, CXr, 3815000, head=False)
arrow(s14, CXr, 3815000, CXm + 10000, 3815000)
arrow(s14, CXr, 4910000, CXr, 5345000, head=False)
arrow(s14, CXr, 5345000, CXm + 10000, 5345000)
tag(s14, MX + MW + 14000, 3000000, 150000, 100000, "YES", 7)
tag(s14, CXm + 25000, 3425000, 150000, 80000, "NO", 7)
tag(s14, MX + MW + 14000, 4595000, 150000, 100000, "YES", 7)
tag(s14, CXm + 25000, 4970000, 150000, 80000, "NO", 7)

# ================================================================ SLIDE 15
s15 = SL[14]
drop_ge(s15, 400)
PX0, PW, PGAP = 470000, 1560000, 125000
PY, PH = 1930000, 3480000
PANELS = [
    ("INPUT LAYER", "blue", [
        "Gmail/Outlook extension", "Manual email analysis",
        "Original EML and headers", "Security logs"]),
    ("PROCESSING LAYER", "green", [
        "FastAPI backend", "Email parsing and preprocessing", "TF-IDF feature extraction",
        "Calibrated Linear SVM", "SPF/DKIM/DMARC engine", "Isolation Forest anomaly detection",
        "URL, IP and CVE intelligence"]),
    ("EVIDENCE AND STORAGE", "yellow", [
        "PostgreSQL / SQLite", "Optional Redis Streams", "Optional email event recording",
        "Security events and incidents"]),
    ("INVESTIGATION LAYER", "purple", [
        "Gemini contextual analysis", "Explainable token contributions",
        "Local investigation fallback", "Security risk and incident management"]),
    ("OUTPUT LAYER", "orange", [
        "React SOC dashboard", "Browser warning banner", "Simple security report",
        "Technical investigation", "Defensive recommendations"]),
]
px = [PX0 + i * (PW + PGAP) for i in range(5)]
for i, (head, col, items) in enumerate(PANELS):
    x = px[i]
    pnl = s15.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Emu(x), Emu(PY), Emu(PW), Emu(PH))
    style(pnl, "F7F7F7", "808080", 9525, radius=0.04)
    hd = s15.shapes.add_shape(MSO_SHAPE.RECTANGLE, Emu(x), Emu(PY), Emu(PW), Emu(340000))
    style(hd, PAL[col][0], PAL[col][1])
    text_in(hd, head, None, pt=8)
    ih = 300000 if len(items) > 5 else 330000
    step = ih + 66000
    iy = PY + 420000
    for it in items:
        ib = s15.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Emu(x + 45000), Emu(iy),
                                  Emu(PW - 90000), Emu(ih))
        style(ib, "FFFFFF", PAL[col][1], 6350, radius=0.18)
        text_in(ib, it, None, pt=7, bold=False)
        iy += step
for i in range(4):
    y = PY + PH // 2
    arrow(s15, px[i] + PW + 9000, y, px[i + 1] - 9000, y)

nt = s15.shapes.add_textbox(Emu(470000), Emu(5480000), Emu(8200000), Emu(260000))
tf = nt.text_frame
tf.word_wrap = True
tf.margin_left = 0
p = tf.paragraphs[0]
p.alignment = PP_ALIGN.CENTER
r = p.add_run()
r.text = ("Email recording and Gemini investigation are optional features; authentication requires original "
          "email evidence.")
r.font.size = Pt(11)
r.font.italic = True
r.font.name = FONT
r.font.color.rgb = RGBColor(0x40, 0x40, 0x40)

# ================================================================ SLIDE 16
s16 = SL[15]
rebuild(shape(s16, 233), [P("3. Machine Learning Integration", True)], pt=14)
rebuild(shape(s16, 235), [P("4. Email Authentication & AI Investigation", True)], pt=13)
HEADS = {227: "1. Requirement Analysis", 230: "2. Data Preparation",
         238: "5. System Development", 241: "6. Testing & Evaluation"}
for sid, txt in HEADS.items():
    rebuild(shape(s16, sid), [P(txt, True)], pt=14)
STEPS = {
    228: ["Literature survey and research gap.",
          "Identify phishing and security challenges.",
          "Define project requirements."],
    231: ["Labeled phishing and legitimate emails.",
          "Text cleaning and normalization.",
          "TF-IDF unigram and bigram extraction."],
    234: ["Calibrated Linear SVM.",
          "Isolation Forest anomaly detection.",
          "Explainable token contributions."],
    236: ["SPF, DKIM and DMARC evaluation.",
          "URL and IP intelligence.",
          "Gemini contextual investigation."],
    239: ["FastAPI and React integration.",
          "Database and event pipeline.",
          "Gmail/Outlook browser extension."],
    242: ["Classification performance metrics.",
          "Authentication and API regression tests.",
          "Frontend build and CI verification."],
}
for sid, items in STEPS.items():
    rebuild(shape(s16, sid), B(items), pt=13.5, bullet_t=0)

# ================================================================ SLIDE 17
s17 = SL[16]
for sh in list(s17.shapes):
    if sh.shape_id == 41:
        sh._element.getparent().remove(sh._element)

CARDS = [("Accuracy", "97.16%"), ("Precision", "95.14%"), ("Recall", "97.74%"),
         ("F1-score", "96.42%"), ("ROC-AUC", "99.57%")]
CW, CGAP = 1640000, 95000
CX0 = 430000
for i, (label, val) in enumerate(CARDS):
    x = CX0 + i * (CW + CGAP)
    card = s17.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Emu(x), Emu(1020000), Emu(CW), Emu(880000))
    style(card, "F7F7F7", "CFCFCF", 12700, radius=0.12)
    tf = card.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = Emu(60000)
    p1 = tf.paragraphs[0]
    p1.alignment = PP_ALIGN.LEFT
    r1 = p1.add_run()
    r1.text = label
    r1.font.size = Pt(11)
    r1.font.name = FONT
    r1.font.color.rgb = RGBColor(0x50, 0x50, 0x50)
    p2 = tf.add_paragraph()
    p2.alignment = PP_ALIGN.LEFT
    r2 = p2.add_run()
    r2.text = val
    r2.font.size = Pt(21)
    r2.font.bold = True
    r2.font.name = FONT
    r2.font.color.rgb = RGBColor.from_string(GREEN)

# dataset table
rows = [("Total emails", "18,634"), ("Legitimate", "11,322"), ("Phishing", "7,312"),
        ("Training samples", "14,907"), ("Testing samples", "3,727")]
dt = s17.shapes.add_table(len(rows) + 1, 2, Emu(430000), Emu(2120000), Emu(3050000), Emu(1620000)).table
dt.columns[0].width = Emu(1820000)
dt.columns[1].width = Emu(1230000)
hdr = ["Historical dataset", "Count"]
for ci, htxt in enumerate(hdr):
    cell = dt.cell(0, ci)
    cell.text = htxt
    cell.fill.solid()
    cell.fill.fore_color.rgb = RGBColor.from_string(CREAM)
for ri, (a, b) in enumerate(rows, start=1):
    dt.cell(ri, 0).text = a
    dt.cell(ri, 1).text = b
for ri in range(len(rows) + 1):
    dt.rows[ri].height = Emu(270000)
    for ci in range(2):
        cell = dt.cell(ri, ci)
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        cell.margin_left = Emu(65000)
        cell.margin_top = Emu(15000)
        cell.margin_bottom = Emu(15000)
        for p in cell.text_frame.paragraphs:
            p.alignment = PP_ALIGN.LEFT if ci == 0 else PP_ALIGN.CENTER
            for r in p.runs:
                r.font.name = FONT
                r.font.size = Pt(11.5)
                r.font.bold = ri == 0

# pie chart
cd = CategoryChartData()
cd.categories = ["Legitimate", "Phishing"]
cd.add_series("Emails", (11322, 7312))
gf = s17.shapes.add_chart(XL_CHART_TYPE.PIE, Emu(3620000), Emu(2040000),
                          Emu(2400000), Emu(1900000), cd)
ch = gf.chart
ch.has_title = True
ch.chart_title.text_frame.text = "Dataset distribution"
for p in ch.chart_title.text_frame.paragraphs:
    for r in p.runs:
        r.font.size = Pt(11)
        r.font.bold = True
        r.font.name = FONT
ch.has_legend = True
ch.legend.position = XL_LEGEND_POSITION.BOTTOM
ch.legend.include_in_layout = False
ch.font.name = FONT
ch.font.size = Pt(9)
pl = ch.plots[0]
pl.has_data_labels = True
dl = pl.data_labels
dl.number_format = "#,##0"
dl.number_format_is_linked = False
dl.position = XL_LABEL_POSITION.OUTSIDE_END
dl.font.size = Pt(9)
pts = pl.series[0].points
for idx, col in ((0, "2E7D32"), (1, "C62828")):
    pts[idx].format.fill.solid()
    pts[idx].format.fill.fore_color.rgb = RGBColor.from_string(col)

# confusion matrix
cm = s17.shapes.add_table(3, 3, Emu(6250000), Emu(2120000), Emu(2620000), Emu(1620000)).table
cm.columns[0].width = Emu(1020000)
cm.columns[1].width = Emu(800000)
cm.columns[2].width = Emu(800000)
cmat = [["Confusion matrix", "Pred. legit", "Pred. phish"],
        ["Actual legit", "2,192", "73"],
        ["Actual phish", "33", "1,429"]]
fills = {("1", "1"): ("C6EFCE", GREEN), ("1", "2"): ("FFC7CE", RED),
         ("2", "1"): ("FFC7CE", RED), ("2", "2"): ("C6EFCE", GREEN)}
for ri in range(3):
    cm.rows[ri].height = Emu(300000)
    for ci in range(3):
        cell = cm.cell(ri, ci)
        cell.text = cmat[ri][ci]
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        cell.margin_left = Emu(45000)
        cell.margin_right = Emu(45000)
        cell.margin_top = Emu(12000)
        cell.margin_bottom = Emu(12000)
        if ri == 0:
            cell.fill.solid()
            cell.fill.fore_color.rgb = RGBColor.from_string(CREAM)
        key = (str(ri), str(ci))
        if key in fills:
            cell.fill.solid()
            cell.fill.fore_color.rgb = RGBColor.from_string(fills[key][0])
        for p in cell.text_frame.paragraphs:
            p.alignment = PP_ALIGN.LEFT if ci == 0 else PP_ALIGN.CENTER
            for r in p.runs:
                r.font.name = FONT
                r.font.size = Pt(10.5)
                r.font.bold = ri == 0 or ci == 0
                if key in fills:
                    r.font.color.rgb = RGBColor.from_string(fills[key][1])

cb = s17.shapes.add_textbox(Emu(6250000), Emu(3780000), Emu(2650000), Emu(260000))
tfc = cb.text_frame
tfc.word_wrap = True
tfc.margin_left = 0
pc = tfc.paragraphs[0]
rc = pc.add_run()
rc.text = "Green cells: correct predictions. Red cells: misclassifications."
rc.font.size = Pt(9)
rc.font.italic = True
rc.font.name = FONT
rc.font.color.rgb = RGBColor(0x50, 0x50, 0x50)

oc = s17.shapes.add_textbox(Emu(430000), Emu(3860000), Emu(4400000), Emu(2100000))
rebuild(oc, [
    H("Expected Outcomes"),
    {"kind": "bullet", "runs": [("Functional email-security prototype with browser-based analysis.", False)]},
    {"kind": "bullet", "runs": [("Explainable phishing classification and authentication evidence.", False)]},
    {"kind": "bullet", "runs": [("Human-readable and technical investigation reports.", False)]},
], pt=12, bullet_t=1, plain_t=0)

vc = s17.shapes.add_textbox(Emu(5000000), Emu(3860000), Emu(3800000), Emu(2100000))
rebuild(vc, [
    H("Software Validation"),
    {"kind": "bullet", "runs": [("195 automated backend tests passed.", False)]},
    {"kind": "bullet", "runs": [("87% backend code coverage.", False)]},
    {"kind": "bullet", "runs": [("All three GitHub CI jobs passed.", False)]},
    {"kind": "bullet", "runs": [("Frontend production build passed.", False)]},
], pt=12, bullet_t=1, plain_t=0)

fn = s17.shapes.add_textbox(Emu(430000), Emu(6180000), Emu(8300000), Emu(420000))
tff = fn.text_frame
tff.word_wrap = True
tff.margin_left = 0
pf = tff.paragraphs[0]
pf.alignment = PP_ALIGN.LEFT
rf = pf.add_run()
rf.text = ("Model metrics represent historical held-out phishing classifier performance, not the accuracy of "
           "the entire ThreatIQ platform.")
rf.font.size = Pt(11)
rf.font.italic = True
rf.font.name = FONT
rf.font.color.rgb = RGBColor(0x40, 0x40, 0x40)

# ================================================================ SLIDE 18
s18 = SL[17]
tl = [sh for sh in s18.shapes if sh.has_table][0]
tbl = tl.table
tbl.columns[0].width = Emu(2100000)
tbl.columns[1].width = Emu(4695082)
for ri, row in enumerate(tbl.rows):
    row.height = Emu(550000 if ri == 0 else 610000)
    for ci, cell in enumerate(row.cells):
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        cell.margin_left = Emu(90000)
        cell.margin_top = Emu(40000)
        cell.margin_bottom = Emu(40000)
        for p in cell.text_frame.paragraphs:
            p.alignment = PP_ALIGN.LEFT
            for r in p.runs:
                r.font.name = FONT
                r.font.size = Pt(13)
                if ri == 0:
                    r.font.bold = True

# ================================================================ SLIDE 19
REFS = [
    [("Salton & Buckley (1988), ", True),
     ("Term-weighting approaches in automatic text retrieval", False, "https://doi.org/10.1016/0306-4573(88)90021-0"),
     ("; Cortes & Vapnik (1995), ", True),
     ("Support-vector networks", False, "https://doi.org/10.1007/BF00994018"), (".", False)],
    [("Fette, Sadeh & Tomasic (2007), ", True),
     ("Learning to Detect Phishing Emails", False, "https://doi.org/10.1145/1242572.1242660"),
     (", WWW 2007.", False)],
    [("Abu-Nimeh et al. (2007), ", True),
     ("A Comparison of Machine Learning Techniques for Phishing Detection", False),
     (", eCrime.", False)],
    [("Ma et al. (2009), ", True),
     ("Beyond Blacklists", False, "https://cseweb.ucsd.edu/~jtma/papers/beyondbl-kdd2009.pdf"),
     (", KDD; Liu et al. (2008), ", True),
     ("Isolation Forest", False, "https://doi.org/10.1109/ICDM.2008.17"), (", ICDM.", False)],
    [("RFC 5322 (2008), ", True), ("Internet Message Format", False, "https://www.rfc-editor.org/info/rfc5322/"),
     ("; RFC 7208 (2014), ", True), ("Sender Policy Framework", False, "https://www.rfc-editor.org/info/rfc7208/"), (".", False)],
    [("RFC 6376 (2011), ", True), ("DKIM", False, "https://www.rfc-editor.org/info/rfc6376/"),
     ("; RFC 7489 (2015) and RFC 9989 (2026), ", True), ("DMARC", False, "https://www.rfc-editor.org/info/rfc7489/"), (".", False)],
    [("RFC 8601 (2019), ", True),
     ("Authentication-Results Header Field", False, "https://www.rfc-editor.org/info/rfc8601/"), (".", False)],
    [("NIST CSF 2.0 (2024)", True, "https://doi.org/10.6028/NIST.CSWP.29"),
     ("; NIST SP 800-61 Rev. 3 (2025), ", True),
     ("Incident Response Recommendations", False, "https://doi.org/10.6028/NIST.SP.800-61r3"), (".", False)],
]
rebuild(shape(SL[18], 2), [{"kind": "bullet", "runs": r, "spc": 5} for r in REFS],
        pt=15, bullet_t=0, max_h=4401205)

# ================================================================ SLIDE 20
rebuild(shape(SL[19], 2), [
    {"kind": "plain", "runs": [("ThreatIQ is a hybrid AI-powered cybersecurity platform integrating phishing "
      "detection, email authentication, explainable machine learning and AI-assisted threat investigation.", False)]},
    {"kind": "plain", "runs": [("The Phase-I prototype includes Gmail and Outlook browser-based analysis, "
      "SPF/DKIM/DMARC authentication, security event monitoring, anomaly detection and human-readable "
      "investigation reports.", False)], "spc": 9},
    {"kind": "plain", "runs": [("The existing phishing classifier achieved ", False), ("97.16% accuracy", True),
      (" on its historical test dataset, while the backend successfully passed ", False),
      ("195 automated tests", True), (".", False)], "spc": 9},
    {"kind": "plain", "runs": [("ThreatIQ aims to bridge the gap between technical cybersecurity intelligence and "
      "practical security decisions for ordinary users and security professionals.", False)], "spc": 9},
], pt=17, plain_t=0, max_h=3800000)

# ================================================================ SLIDE 21
FUT = [
    ("1. Advanced Email Integration\n",
     "Gmail API and Microsoft Graph for authorized automatic inbox monitoring."),
    ("2. Enhanced Phishing Detection\n",
     "Transformer-based NLP, sender impersonation detection, QR code inspection and safe attachment intelligence."),
    ("3. Phishing Campaign Intelligence\n",
     "Identify potentially related phishing emails using historical indicators and content similarity."),
    ("4. Adaptive Security Intelligence\n",
     "Analyst feedback, security memory, controlled model retraining and cybersecurity investment optimization."),
]
blocks = [P("Planned Phase-II development", True, spc=0, size=15)]
for lead, body in FUT:
    blocks.append({"kind": "plain", "runs": [(lead, True), (body, False)], "spc": 11})
rebuild(shape(SL[20], 2), blocks, pt=17, plain_t=0, max_h=4300000)

# ================================================================ SLIDE 22
s22 = SL[21]
ph = shape(s22, 179)
tf = ph.text_frame
p = tf.add_paragraph()
p.alignment = PP_ALIGN.CENTER
r = p.add_run()
r.text = "ThreatIQ"
r.font.size = Pt(30)
r.font.bold = True
r.font.name = FONT
r.font.color.rgb = RGBColor.from_string("7030A0")
p2 = tf.add_paragraph()
p2.alignment = PP_ALIGN.CENTER
r2 = p2.add_run()
r2.text = "Detect. Understand. Investigate. Protect."
r2.font.size = Pt(18)
r2.font.name = FONT
r2.font.color.rgb = RGBColor(0x40, 0x40, 0x40)

PRS.save(DST)
print("saved", DST)
