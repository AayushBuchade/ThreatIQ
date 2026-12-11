"""Build ThreatIQ Phase-I Final Presentation from the existing shital.pptx template.

Editing-only: all 22 slides, 4:3 geometry, logos, headers, footers, tables and
fonts are preserved; only project-specific text and the three diagrams change.
"""
import copy
import math
import os
import sys

from pptx import Presentation
from pptx.util import Emu, Pt
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE, MSO_CONNECTOR
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.oxml.ns import qn
from pptx.text.text import _Paragraph

BASE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(BASE, "shital.pptx")
DST = os.path.join(BASE, "ThreatIQ_Phase_I_Final_Presentation.pptx")

A = qn("a:p")[:-2] + "}"

PRS = Presentation(SRC)
SLIDES = PRS.slides


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def shape(slide, sid):
    for sh in slide.shapes:
        if sh.shape_id == sid:
            return sh
    raise KeyError(f"shape {sid} not on slide")


def _has_bullet(p_el):
    pPr = p_el.find(A + "pPr")
    if pPr is None:
        return False
    return any(pPr.find(A + t) is not None for t in ("buChar", "buAutoNum", "buBlip"))


def _template(tf, want_bullet, idx=None):
    if idx is not None:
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


def _strip_paras(tf):
    txBody = tf._txBody
    for p in txBody.findall(A + "p"):
        txBody.remove(p)


def _run_model(p_el):
    r = p_el.find(A + "r")
    return r.find(A + "rPr") if r is not None else None


def _add_runs(para, text, bold, model_rPr, pt, url=None):
    r = para.add_run()
    if model_rPr is not None:
        r._r.insert(0, copy.deepcopy(model_rPr))
    rPr = r._r.find(A + "rPr")
    if rPr is None:
        rPr = r._r.makeelement(A + "rPr", {})
        r._r.insert(0, rPr)
    if bold is not None:
        rPr.set("b", "1" if bold else "0")
    if pt:
        rPr.set("sz", str(int(round(pt * 100))))
    if rPr.find(A + "latin") is None:
        lat = rPr.makeelement(A + "latin", {"typeface": "Times New Roman"})
        rPr.append(lat)
    r.text = text
    if url:
        r.hyperlink.address = url
        r.font.color.rgb = RGBColor(0x00, 0x00, 0x00)
        r.font.underline = False
    return r


def _est_height(blocks, width_emu, pt):
    usable_in = width_emu / 914400.0 - 0.20
    cpl = max(10, int(usable_in * 72.0 / (pt * 0.47)))
    lines = 0.0
    spc = 0.0
    for b in blocks:
        text = "".join(r[0] for r in b["runs"]).replace("\n", " ")
        lines += max(1, math.ceil(len(text) / cpl))
        spc += b.get("spc", 0)
    return (lines * pt * 1.24 + spc) / 72.0


def rebuild(sh, blocks, max_pt=18, min_pt=10, plain_t=None, bullet_t=None,
            max_h=None, pt=None, align=None):
    """Rewrite a text frame from blocks, keeping template paragraph styling."""
    tf = sh.text_frame
    tf.word_wrap = True
    tpl_plain = _template(tf, False, plain_t)
    tpl_bul = _template(tf, True, bullet_t)

    if pt is None:
        avail = (max_h if max_h else sh.height) / 914400.0 - 0.10
        pt = min_pt
        for cand in range(int(max_pt), int(min_pt) - 1, -1):
            if _est_height(blocks, sh.width, cand) <= avail:
                pt = cand
                break
        else:
            pt = min_pt

    _strip_paras(tf)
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
        if b.get("spc_a") is not None:
            try:
                para.space_after = Pt(b["spc_a"])
            except Exception:
                pass
        al = b.get("align", align)
        if al is not None:
            para.alignment = al
        first = True
        for run in b["runs"]:
            text, bold = run[0], run[1]
            url = run[2] if len(run) > 2 else None
            parts = text.split("\n")
            for k, part in enumerate(parts):
                if k > 0:
                    para.add_line_break()
                if part:
                    _add_runs(para, part, bold, model, b.get("size", pt), url)
        # tidy: nothing else needed
    return pt


def bullets(items, bold_lead=None):
    out = []
    for it in items:
        out.append({"kind": "bullet", "runs": [(it, False)]})
    return out


def B(items):
    return [{"kind": "bullet", "runs": [(t, False)]} for t in items]


def H(t):
    return {"kind": "plain", "runs": [(t, True)]}


def P(t, bold=False):
    return {"kind": "plain", "runs": [(t, bold)]}


def BLANK(spc=0):
    return {"kind": "plain", "runs": [("", False)], "spc": spc}


def set_cell(cell, text):
    tf = cell.text_frame
    paras = tf.paragraphs
    p = paras[0]
    runs = p.runs
    if runs:
        runs[0].text = text
        for r in runs[1:]:
            r._r.getparent().remove(r._r)
    else:
        p.add_run().text = text
    for extra in paras[1:]:
        extra._p.getparent().remove(extra._p)


# --------------------------------------------------------------------------
# diagram helpers
# --------------------------------------------------------------------------
PAL = {
    "blue": ("DEEBF7", "2E75B6"),
    "yellow": ("FFF2CC", "BF9000"),
    "green": ("E2EFDA", "548235"),
    "red": ("FBE5E5", "C00000"),
    "orange": ("FCE4D6", "C55A11"),
    "purple": ("E9E1F2", "7030A0"),
    "gray": ("F2F2F2", "7F7F7F"),
}


def style_shape(sh, fill, line, line_w=12700):
    sh.shadow.inherit = False
    if fill is None:
        sh.fill.background()
    else:
        sh.fill.solid()
        sh.fill.fore_color.rgb = RGBColor.from_string(fill)
    if line is None:
        sh.line.fill.background()
    else:
        sh.line.color.rgb = RGBColor.from_string(line)
        sh.line.width = Emu(line_w)


def put_text(sh, title, sub=None, pt=8, sub_pt=None, color="000000", bold=True):
    tf = sh.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = Emu(25000)
    tf.margin_right = Emu(25000)
    tf.margin_top = Emu(10000)
    tf.margin_bottom = Emu(10000)
    p0 = tf.paragraphs[0]
    p0.alignment = PP_ALIGN.CENTER
    r = p0.add_run()
    r.text = title
    r.font.size = Pt(pt)
    r.font.bold = bold
    r.font.name = "Times New Roman"
    r.font.color.rgb = RGBColor.from_string(color)
    if sub:
        p1 = tf.add_paragraph()
        p1.alignment = PP_ALIGN.CENTER
        r1 = p1.add_run()
        r1.text = sub
        r1.font.size = Pt(sub_pt or max(6.0, pt - 1.2))
        r1.font.bold = False
        r1.font.name = "Times New Roman"
        r1.font.color.rgb = RGBColor.from_string("404040")


def node(slide, x, y, w, h, title, sub=None, color="blue", pt=8, shape_id=MSO_SHAPE.ROUNDED_RECTANGLE):
    fill, line = PAL[color]
    sh = slide.shapes.add_shape(shape_id, Emu(int(x)), Emu(int(y)), Emu(int(w)), Emu(int(h)))
    if shape_id == MSO_SHAPE.ROUNDED_RECTANGLE:
        try:
            sh.adjustments[0] = 0.14
        except Exception:
            pass
    style_shape(sh, fill, line)
    put_text(sh, title, sub, pt=pt)
    return sh


def arrow(slide, x1, y1, x2, y2, head=True, color="404040", w=12700, dash=None):
    conn = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Emu(int(x1)), Emu(int(y1)),
                                      Emu(int(x2)), Emu(int(y2)))
    conn.line.color.rgb = RGBColor.from_string(color)
    conn.line.width = Emu(w)
    ln = conn.line._get_or_add_ln()
    if head:
        tail = ln.makeelement(A + "tailEnd", {"type": "triangle", "w": "med", "len": "med"})
        ln.append(tail)
    if dash:
        prst = ln.makeelement(A + "prstDash", {"val": dash})
        ln.insert(0, prst)
    return conn


def label(slide, x, y, w, h, text, pt=6.5, color="C00000"):
    tb = slide.shapes.add_textbox(Emu(int(x)), Emu(int(y)), Emu(int(w)), Emu(int(h)))
    tf = tb.text_frame
    tf.word_wrap = False
    tf.margin_left = Emu(0)
    tf.margin_right = Emu(0)
    tf.margin_top = Emu(0)
    tf.margin_bottom = Emu(0)
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = text
    r.font.size = Pt(pt)
    r.font.bold = True
    r.font.name = "Times New Roman"
    r.font.color.rgb = RGBColor.from_string(color)


def drop_picture(slide, name):
    for sh in list(slide.shapes):
        if sh.name == name:
            rid = None
            blip = sh._element.find(".//" + A + "blip")
            if blip is not None:
                rid = blip.get(qn("r:embed"))
            sh._element.getparent().remove(sh._element)
            if rid:
                try:
                    slide.part.drop_rel(rid)
                except Exception:
                    pass
            return
    raise KeyError(name)


# ==========================================================================
# SLIDE 1 - Title
# ==========================================================================
s1 = SLIDES[0]
title_shape = shape(s1, 10)
tf = title_shape.text_frame
_tf_blocks = [{"kind": "plain", "runs": [
    ("Title of Project: ", True),
    ("Cyber Threat Intelligence Platform : AI-Powered Cyber Threat Detection, "
     "Email Security and SOC Intelligence Platform", True),
]}]
rebuild(title_shape, _tf_blocks, pt=24, align=PP_ALIGN.CENTER)

names = shape(s1, 61)
rebuild(names, [
    {"kind": "plain", "runs": [("Name of Students:", True)], "size": 24, "spc": 0, "spc_a": 0, "ls": 1.0},
    {"kind": "plain", "runs": [("\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 Aayush Buchade", False)], "size": 22, "spc": 4, "spc_a": 0, "ls": 1.0, "align": PP_ALIGN.LEFT},
    {"kind": "plain", "runs": [("\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 Krishna Maurya", False)], "size": 22, "spc": 0, "spc_a": 0, "ls": 1.0, "align": PP_ALIGN.LEFT},
    {"kind": "plain", "runs": [("\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 Namrata Waidande", False)], "size": 22, "spc": 0, "spc_a": 0, "ls": 1.0, "align": PP_ALIGN.LEFT},
    {"kind": "plain", "runs": [("\u00a0 \u00a0 \u00a0 \u00a0 \u00a0 Yash Das", False)], "size": 22, "spc": 0, "spc_a": 0, "ls": 1.0, "align": PP_ALIGN.LEFT},
], pt=22)

guide = shape(s1, 62)
rebuild(guide, [
    {"kind": "plain", "runs": [("Under Guidance of ", True)], "size": 26, "spc": 0, "spc_a": 0, "ls": 1.0},
    {"kind": "plain", "runs": [("Prof. Umabharti Yadav", False)], "size": 22, "spc": 0, "spc_a": 0, "ls": 1.0},
], pt=22)

# ==========================================================================
# SLIDE 2 - Introduction & Domain Overview
# ==========================================================================
s2 = SLIDES[1]
rebuild(shape(s2, 2), [
    {"kind": "bullet", "runs": [
        ("Brief Introduction:\n", True),
        ("ThreatIQ", True),
        (" is a hybrid AI cybersecurity platform that detects phishing emails, "
         "investigates suspicious indicators and provides understandable security "
         "recommendations. It combines machine learning, email authentication protocols, "
         "external threat intelligence and Generative AI within a unified ", False),
        ("Security Operations Center", True),
        (" platform.", False),
    ]},
    BLANK(),
    H("Why Important?"),
    {"kind": "bullet", "runs": [("Phishing", True), (" remains a significant cybersecurity threat.", False)]},
    {"kind": "bullet", "runs": [("Users often struggle to identify ", False), ("deceptive emails", True), (".", False)]},
    {"kind": "bullet", "runs": [("Traditional warning messages may not explain ", False),
                                ("why an email is suspicious", True), (".", False)]},
    {"kind": "bullet", "runs": [("Integrated detection and investigation can support ", False),
                                ("faster defensive decisions", True), (".", False)]},
    BLANK(),
    H("Current Scenario:"),
    {"kind": "bullet", "runs": [("Attackers exploit ", False), ("social engineering and sender impersonation", True), (".", False)]},
    {"kind": "bullet", "runs": [("Text classifiers can produce ", False), ("false positives and false negatives", True), (".", False)]},
    {"kind": "bullet", "runs": [("Authentication, threat intelligence and investigation tools may ", False),
                                ("operate separately", True), (".", False)]},
    {"kind": "bullet", "runs": [("Users need ", False), ("accessible, evidence-based security explanations", True), (".", False)]},
], max_pt=18, plain_t=2, bullet_t=3, max_h=5931290)

# ==========================================================================
# SLIDE 3 - Introduction & Domain Overview (flow diagram + applications)
# ==========================================================================
s3 = SLIDES[2]
drop_picture(s3, "Picture 2")

# two-row serpentine flow, same placement as the removed picture
X0, W_TOTAL = 531453, 7726190
BW, GAP = 1700000, 308730
ROW1_Y, ROW2_Y, BH = 1180000, 2700000, 900000
mid1 = ROW1_Y + BH // 2
nodes1 = [
    ("Gmail / Outlook / Manual Email / EML Upload", None, "blue"),
    ("Email Extraction", "Headers, body, URLs", "yellow"),
    ("ML Phishing Detection", "TF-IDF + Linear SVM", "green"),
    ("Authentication &\nThreat Intelligence", "SPF, DKIM, DMARC, URLs", "orange"),
]
xs = [X0 + i * (BW + GAP) for i in range(4)]
for i, (t, sub, col) in enumerate(nodes1):
    node(s3, xs[i], ROW1_Y, BW, BH, t, sub, col, pt=9)
for i in range(3):
    arrow(s3, xs[i] + BW + 12000, mid1, xs[i + 1] - 12000, mid1)
arrow(s3, xs[3] + BW // 2, ROW1_Y + BH + 12000, xs[3] + BW // 2, ROW2_Y - 12000)

BW2 = 2308730
xs2 = [X0 + (2 - i) * (BW2 + 405000) for i in range(3)]
mid2 = ROW2_Y + BH // 2
nodes2 = [
    ("Evidence-Based Investigation", "Model and authentication evidence", "green"),
    ("AI Security Report", "Gemini + local fallback", "purple"),
    ("User / SOC Analyst Decision", "Understand and act", "blue"),
]
for i, (t, sub, col) in enumerate(nodes2):
    node(s3, xs2[i], ROW2_Y, BW2, BH, t, sub, col, pt=9)
for i in range(2):
    arrow(s3, xs2[i] - 12000, mid2, xs2[i + 1] + BW2 + 12000, mid2)

rebuild(shape(s3, 2), [
    P("\u2022 Real-World Applications:", True),
    {"kind": "plain", "runs": [("Enterprise email security and SOC teams", False)]},
    {"kind": "plain", "runs": [("Banking and financial fraud investigation", False)]},
    {"kind": "plain", "runs": [("Educational institutions and student email protection", False)]},
    {"kind": "plain", "runs": [("Personal Gmail and Outlook security assistance", False)]},
    {"kind": "plain", "runs": [("Cybersecurity incident investigation and risk assessment", False)]},
], max_pt=18, plain_t=0, bullet_t=1, max_h=3693319)

# ==========================================================================
# SLIDE 4 - Motivation
# ==========================================================================
s4 = SLIDES[3]
rebuild(shape(s4, 11), [
    P("Motivation", True),
    {"kind": "plain", "runs": [("The motivation behind ThreatIQ is to address the increasing complexity of phishing "
      "attacks and the difficulty ordinary users face when determining whether an email is "
      "trustworthy.", False)], "spc": 6},
    {"kind": "plain", "runs": [("Existing detection methods may provide a classification without explaining the evidence. "
      "ThreatIQ combines machine learning, sender authentication, URL intelligence and contextual "
      "AI reports to help users understand suspicious messages and take appropriate defensive "
      "actions.", False)], "spc": 6},
    {"kind": "plain", "runs": [("Our motivation is to make cybersecurity accessible to non-technical users while providing "
      "detailed investigation evidence for security professionals.", False)], "spc": 6},
], max_pt=18, plain_t=0)

# ==========================================================================
# SLIDES 5-8 - Literature Survey tables
# ==========================================================================
LIT = [
    # 5
    [
        ("1", "Salton &amp; Buckley (1988)", "Text features", "Term weighting / TF-IDF",
         "Information retrieval collections", "Effective weighted text features", "Limited semantic context"),
        ("2", "Cortes &amp; Vapnik (1995)", "Classification", "Support Vector Machines",
         "Benchmark classification data", "Effective margin-based learning", "Requires suitable features"),
        ("3", "Fette et al. (2007)", "Phishing email detection", "ML with email features",
         "Phishing and legitimate emails", "Email features enable detection", "Dependent on available indicators"),
        ("4", "Abu-Nimeh et al. (2007)", "Phishing classification", "Comparison of ML classifiers",
         "Labeled phishing email corpus", "Classifier performance varies", "Dataset and feature dependence"),
    ],
    # 6
    [
        ("5", "Ma et al. (2009)", "Malicious website detection", "Statistical URL classification",
         "Labeled malicious and benign URLs", "URL features support detection", "Changing attack patterns"),
        ("6", "Liu et al. (2008)", "Anomaly detection", "Isolation Forest",
         "Benchmark anomaly datasets", "Efficient isolation of unusual samples", "Anomalies are not always attacks"),
        ("7", "RFC 5322 (2008)", "Internet email structure", "Standard message format",
         "Not applicable \u2014 standard", "Defines email header and body syntax", "Does not authenticate senders"),
    ],
    # 7
    [
        ("8", "RFC 7208 (2014)", "Sender authorization", "SPF and DNS policy evaluation",
         "Not applicable \u2014 standard", "Checks authorized sending servers", "Requires reliable SMTP information"),
        ("9", "RFC 6376 (2011)", "Message signing", "DKIM digital signatures",
         "Not applicable \u2014 standard", "Verifies domain-linked signatures", "Requires original signed content"),
        ("10", "RFC 7489 (2015); RFC 9989 (2026)", "Sender-domain alignment", "DMARC",
         "Not applicable \u2014 standard", "Uses aligned SPF or DKIM authentication",
         "Auth. alone cannot detect all phishing"),
    ],
    # 8
    [
        ("11", "RFC 8601 (2019)", "Auth. reporting", "Auth.-Results headers",
         "Not applicable \u2014 standard", "Conveys auth. results", "Requires a trustworthy source"),
        ("12", "NIST CSF 2.0 (2024)", "Security risk management", "Cybersecurity framework",
         "Not applicable \u2014 framework", "Structured cybersecurity activities",
         "Requires tuned controls"),
        ("13", "NIST SP 800-61 Rev. 3 (2025)", "Incident response", "Risk-based incident management",
         "Not applicable \u2014 guidance", "Integrates response with risk management",
         "Not an automated detection model"),
    ],
]

for si, rows in zip((4, 5, 6, 7), LIT):
    tbl_shape = None
    for sh in SLIDES[si].shapes:
        if sh.has_table:
            tbl_shape = sh
            break
    tbl = tbl_shape.table
    while len(tbl.rows) - 1 > len(rows):
        tbl._tbl.remove(tbl.rows[-1]._tr)
    for ri, row in enumerate(rows, start=1):
        for ci, val in enumerate(row):
            if ri >= len(tbl.rows):
                break
            set_cell(tbl.cell(ri, ci), val.replace("&amp;", "&"))

# ==========================================================================
# SLIDE 9 - Research Gap / Problem Identification
# ==========================================================================
s9 = SLIDES[8]
rebuild(shape(s9, 10), [
    H("Limitations of Existing Systems"),
    {"kind": "bullet", "runs": [("Email classification alone cannot ", False), ("establish sender authenticity", True), (".", False)]},
    {"kind": "bullet", "runs": [("Traditional filtering may provide ", False), ("limited explanations", True), (" to recipients.", False)]},
    {"kind": "bullet", "runs": [("Text-based detection may miss ", False), ("subtle social engineering", True), (".", False)]},
    {"kind": "bullet", "runs": [("Authentication results require ", False), ("reliable original evidence", True), (".", False)]},
    {"kind": "bullet", "runs": [("Detection and incident investigation may exist in ", False), ("separate tools", True), (".", False)]},
    BLANK(),
    H("Identified Research Gap"),
    {"kind": "bullet", "runs": [("Need for ", False), ("integrated ML, email authentication and threat intelligence", True), (".", False)]},
    {"kind": "bullet", "runs": [("Need for ", False), ("accessible AI-generated investigation reports", True), (".", False)]},
    {"kind": "bullet", "runs": [("Need for ", False), ("direct email security assistance within webmail", True), (".", False)]},
    {"kind": "bullet", "runs": [("Need for evidence-based decisions that distinguish ", False),
                                ("confirmed facts from possible risks", True), (".", False)]},
], max_pt=20, plain_t=0, bullet_t=1, max_h=5909310)

# ==========================================================================
# SLIDE 10 - Proposed Solution
# ==========================================================================
s10 = SLIDES[9]
rebuild(shape(s10, 80), [P("Proposed Solution: ThreatIQ", True)], pt=28)
rebuild(shape(s10, 10), [
    {"kind": "bullet", "runs": [("Hybrid phishing detection using ", False), ("TF-IDF and calibrated Linear SVM", True), (".", False)]},
    {"kind": "bullet", "runs": [("Gmail and Outlook browser extension for ", False), ("opened-message analysis", True), (".", False)]},
    {"kind": "bullet", "runs": [("Original EML and header analysis using ", False), ("SPF, DKIM and DMARC", True), (".", False)]},
    {"kind": "bullet", "runs": [("Suspicious URL analysis and ", False), ("external threat reputation", True), (" enrichment.", False)]},
    {"kind": "bullet", "runs": [("Human-readable AI investigation using ", False), ("Gemini with a local fallback", True), (".", False)]},
    {"kind": "bullet", "runs": [("Integrated security event monitoring, risk assessment and incident management.", False)]},
], max_pt=18, plain_t=0, bullet_t=1, max_h=4050000)

# ==========================================================================
# SLIDE 11 - Problem Statement & Objectives
# ==========================================================================
s11 = SLIDES[10]
rebuild(shape(s11, 5), [
    P("To develop a hybrid AI cybersecurity platform that identifies potentially malicious "
      "emails, evaluates sender authentication, explains detection evidence and supports "
      "security investigations through an integrated and accessible interface.", False),
], max_pt=18, plain_t=0, max_h=1200329)

rebuild(shape(s11, 3), [
    {"kind": "bullet", "runs": [("Study phishing attacks and existing detection approaches.", False)]},
    {"kind": "bullet", "runs": [("Develop machine learning-based phishing email classification.", False)]},
    {"kind": "bullet", "runs": [("Integrate Gmail and Outlook browser-based protection.", False)]},
    {"kind": "bullet", "runs": [("Analyze SPF, DKIM and DMARC using original email evidence.", False)]},
    {"kind": "bullet", "runs": [("Generate understandable AI-assisted investigation reports.", False)]},
    {"kind": "bullet", "runs": [("Integrate threat intelligence, anomaly detection and incident management.", False)]},
    {"kind": "bullet", "runs": [("Evaluate detection performance, reliability and usability.", False)]},
], max_pt=18, bullet_t=1, max_h=3354765)

# ==========================================================================
# SLIDE 12 - Project Innovation
# ==========================================================================
s12 = SLIDES[11]
rebuild(shape(s12, 7), [
    {"kind": "bullet", "runs": [("Hybrid intelligence combining ", False), ("local ML, authentication and Generative AI", True), (".", False)]},
    {"kind": "bullet", "runs": [("Direct email analysis through a ", False), ("Gmail and Outlook browser extension", True), (".", False)]},
    {"kind": "bullet", "runs": [("Evidence-based ", False), ("SPF, DKIM and DMARC verification", True), (".", False)]},
    {"kind": "bullet", "runs": [("Explainable ML using ", False), ("original token contributions", True), (".", False)]},
    {"kind": "bullet", "runs": [("Dual investigation modes for ", False), ("ordinary users and technical analysts", True), (".", False)]},
    {"kind": "bullet", "runs": [("Contextual Gemini analysis with ", False), ("evidence citations and local fallback", True), (".", False)]},
    {"kind": "bullet", "runs": [("Integration of email security with ", False), ("broader SOC investigation", True), (" capabilities.", False)]},
], max_pt=18, bullet_t=0, max_h=3970318)

# ==========================================================================
# SLIDE 13 - System Requirement Specifications
# ==========================================================================
s13 = SLIDES[12]
rebuild(shape(s13, 202), B([
    "Analyze email subject, sender and body.",
    "Support original EML and raw header input.",
    "Evaluate phishing probability and available authentication evidence.",
    "Display suspicious words and URL indicators.",
    "Generate AI investigation reports.",
    "Record security events and manage incidents.",
]), max_pt=14, bullet_t=0, max_h=2230000)

rebuild(shape(s13, 204), B([
    "Accuracy: reliable classification and evidence handling.",
    "Performance: responsive local analysis.",
    "Usability: understandable security explanations.",
    "Security: local processing, optional recording and protected API credentials.",
    "Reliability: graceful handling of unavailable services.",
    "Scalability: modular backend and database architecture.",
]), max_pt=14, bullet_t=0, max_h=2230000)

rebuild(shape(s13, 206), B([
    "Python, FastAPI, Scikit-learn.",
    "React.js, Vite, Tailwind CSS.",
    "PostgreSQL, SQLite, optional Redis.",
    "Gemini API and threat intelligence services.",
    "Chrome browser with Manifest V3 extension.",
    "Docker, GitHub, Pytest.",
]), max_pt=14, bullet_t=0, max_h=2230000)

rebuild(shape(s13, 208), B([
    "Intel Core i5 / Ryzen 5 or equivalent recommended.",
    "8 GB RAM recommended; 16 GB preferable for development.",
    "SSD storage.",
    "Internet connection for DNS and external APIs.",
    "GPU optional; not required for local SVM inference.",
]), max_pt=14, bullet_t=0, max_h=2230000)

# ==========================================================================
# SLIDE 14 - Analysis Model (activity diagram)
# ==========================================================================
s14 = SLIDES[13]
rebuild(shape(s14, 302), B([
    "Use Case Diagram: Email users and SOC analysts interact with ThreatIQ.",
    "DFD: Email input flows through classification, authentication and investigation modules.",
    "Activity Diagram: Represents the complete email investigation workflow.",
    "Component Diagram: Connects browser extension, frontend, backend, ML models, database and APIs.",
]), max_pt=16, bullet_t=0, max_h=4370000)

drop_picture(s14, "Activity Diagram")

# frame matching the removed picture footprint
FX, FY, FW, FH = 4386800, 999841, 4300000, 4790317
frame = s14.shapes.add_shape(MSO_SHAPE.RECTANGLE, Emu(FX), Emu(FY), Emu(FW), Emu(FH))
style_shape(frame, None, "333333", line_w=6350)

MX, MW = FX + 50000, 1950000          # main column
RX, RW = FX + 2180000, 2060000        # right branch column
CXm, CXr = MX + MW // 2, RX + RW // 2
SMALL = 7

def ymid(y, h):
    return y + h // 2

# start
ov = s14.shapes.add_shape(MSO_SHAPE.OVAL, Emu(CXm - 85000), Emu(1080000), Emu(170000), Emu(170000))
style_shape(ov, "000000", "000000", 6350)
lab = s14.shapes.add_textbox(Emu(CXm + 120000), Emu(1126000), Emu(700000), Emu(120000))
tf = lab.text_frame; tf.margin_left = 0
r = tf.paragraphs[0].add_run(); r.text = "Start"; r.font.size = Pt(6.5); r.font.name = "Times New Roman"

b1 = node(s14, MX, 1300000, MW, 340000, "Open Email / Submit Email / Upload EML", None, "blue", pt=SMALL)
b2 = node(s14, MX, 1700000, MW, 280000, "Extract Email Content", None, "yellow", pt=SMALL)
b3 = node(s14, MX, 2040000, MW, 280000, "Run ML Classification", None, "green", pt=SMALL)
d1 = node(s14, MX, 2874000, MW, 480000, "Original Authentication Evidence Available?", None,
          "orange", pt=6.5, shape_id=MSO_SHAPE.DIAMOND)

b5 = node(s14, MX, 3450000, MW, 255000, "Mark Authentication as Not Verified", None, "red", pt=6.5)
b4 = node(s14, RX, 2904000, RW, 420000, "Perform Available SPF, DKIM and DMARC Checks", None, "green", pt=6)
b6 = node(s14, MX, 3780000, MW, 280000, "Inspect URLs and Model Indicators", None, "yellow", pt=SMALL)
b7 = node(s14, MX, 4120000, MW, 290000, "Display Simple Security Report", None, "blue", pt=SMALL)
d2 = node(s14, MX, 4440000, MW, 400000, "User Requests Investigation?", None,
          "orange", pt=6.5, shape_id=MSO_SHAPE.DIAMOND)
b8 = node(s14, RX, 4490000, RW, 300000, "Record Event and Generate AI Report", None, "purple", pt=6.5)
b9 = node(s14, MX, 4930000, MW, 280000, "Display Initial Analysis", None, "gray", pt=SMALL)

end = s14.shapes.add_shape(MSO_SHAPE.OVAL, Emu(CXm - 85000), Emu(5280000), Emu(170000), Emu(170000))
style_shape(end, "000000", "000000", 6350)
end.line.width = Emu(25400)
end.fill.solid(); end.fill.fore_color.rgb = RGBColor.from_string("FFFFFF")
lab = s14.shapes.add_textbox(Emu(CXm + 120000), Emu(5331000), Emu(700000), Emu(120000))
tf = lab.text_frame; tf.margin_left = 0
r = tf.paragraphs[0].add_run(); r.text = "End"; r.font.size = Pt(6.5); r.font.name = "Times New Roman"

# connectors
arrow(s14, CXm, 1250000, CXm, 1300000 - 8000)
arrow(s14, CXm, 1640000, CXm, 1700000 - 8000)
arrow(s14, CXm, 1980000, CXm, 2040000 - 8000)
arrow(s14, CXm, 2320000, CXm, 2874000 - 8000)
arrow(s14, CXm, 3354000, CXm, 3415000 - 8000)
arrow(s14, MX + MW, ymid(2904000, 420000), RX - 8000, ymid(2904000, 420000))
arrow(s14, CXm, 3705000, CXm, 3780000 - 8000)
arrow(s14, CXm, 4060000, CXm, 4120000 - 8000)
arrow(s14, CXm, 4410000, CXm, 4440000 - 8000)
arrow(s14, MX + MW, ymid(4490000, 300000), RX - 8000, ymid(4490000, 300000))
arrow(s14, CXm, 4840000, CXm, 4930000 - 8000)
arrow(s14, CXm, 5210000, CXm, 5280000 - 8000)

# merge from both auth branches into "Inspect URLs"
arrow(s14, CXr, 3324000, CXr, 3742500, head=False)
arrow(s14, CXr, 3742500, CXm + 10000, 3742500)
# YES record path back to the end
arrow(s14, CXr, 4790000, CXr, 5245000, head=False)
arrow(s14, CXr, 5245000, CXm + 10000, 5245000)

label(s14, MX + MW + 12000, 2945000, 165000, 110000, "YES", 6.5)
label(s14, CXm + 25000, 3364000, 150000, 80000, "NO", 6.5)
label(s14, MX + MW + 12000, 4490000, 165000, 110000, "YES", 6.5)
label(s14, CXm + 25000, 4849000, 150000, 80000, "NO", 6.5)

# ==========================================================================
# SLIDE 15 - Proposed System (architecture)
# ==========================================================================
s15 = SLIDES[14]
drop_picture(s15, "Proposed Workflow Diagram")

PX0, PW, PGAP = 480000, 1550000, 120000
PY, PH = 1980000, 3450000
panels = [
    ("INPUT SOURCES", "blue", [
        "Gmail & Outlook extension", "Manual email analysis",
        "EML files & raw headers", "Security logs"]),
    ("PROCESSING LAYER", "green", [
        "FastAPI backend", "Email parsing & preprocessing", "TF-IDF feature extraction",
        "Calibrated Linear SVM", "SPF / DKIM / DMARC engine", "Isolation Forest anomaly",
        "URL & IP intelligence"]),
    ("EVIDENCE & STORAGE", "yellow", [
        "PostgreSQL / SQLite", "Optional Redis Streams", "Security events", "Incidents"]),
    ("INVESTIGATION", "purple", [
        "Gemini AI", "Explainable token contributions",
        "Evidence-based local fallback", "Risk & incident management"]),
    ("OUTPUT", "orange", [
        "React SOC dashboard", "Simple email security report", "Technical investigation",
        "Defensive recommendations", "Browser warning banner"]),
]
panel_x = [PX0 + i * (PW + PGAP) for i in range(5)]
for i, (head, col, items) in enumerate(panels):
    px = panel_x[i]
    panel = s15.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Emu(px), Emu(PY), Emu(PW), Emu(PH))
    panel.adjustments[0] = 0.04
    style_shape(panel, "F7F7F7", "808080", 9525)
    hdr = s15.shapes.add_shape(MSO_SHAPE.RECTANGLE, Emu(px), Emu(PY), Emu(PW), Emu(330000))
    style_shape(hdr, PAL[col][0], PAL[col][1])
    put_text(hdr, head, None, pt=7.5)
    iy = PY + 410000
    ih = 300000 if len(items) > 5 else 330000
    step = ih + 72000
    for it in items:
        ib = s15.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Emu(px + 40000), Emu(iy), Emu(PW - 80000), Emu(ih))
        ib.adjustments[0] = 0.18
        style_shape(ib, "FFFFFF", PAL[col][1], 6350)
        put_text(ib, it, None, pt=6.5, bold=False)
        iy += step

for i in range(4):
    ax = panel_x[i] + PW + 10000
    bx = panel_x[i + 1] - 10000
    y = PY + PH // 2
    arrow(s15, ax, y, bx, y)

# ==========================================================================
# SLIDE 16 - Methodology
# ==========================================================================
s16 = SLIDES[15]
steps = [
    (228, [
        "Literature survey and research gap.",
        "Identify phishing and cybersecurity challenges.",
        "Define email and SOC requirements.",
    ]),
    (231, [
        "Collect labeled phishing and legitimate emails.",
        "Clean and normalize email text.",
        "Extract TF-IDF unigram and bigram features.",
    ]),
    (234, [
        "Calibrated Linear SVM for phishing.",
        "Isolation Forest for event anomalies.",
        "Token contribution-based explanations.",
    ]),
    (236, [
        "SPF, DKIM and DMARC analysis.",
        "URL and IP threat intelligence.",
        "Gemini contextual investigation.",
    ]),
    (239, [
        "FastAPI backend and React frontend.",
        "Database and security event pipeline.",
        "Gmail/Outlook Chrome extension.",
    ]),
    (242, [
        "Classification performance metrics.",
        "Authentication and API regression tests.",
        "Frontend build and integration checks.",
    ]),
]
for sid, items in steps:
    rebuild(shape(s16, sid), B(items), max_pt=14, bullet_t=0, max_h=1750000)

# ==========================================================================
# SLIDE 17 - Expected Outcomes & Evaluation Metrics
# ==========================================================================
s17 = SLIDES[16]
rebuild(shape(s17, 41), [
    H("Expected Outcomes"),
    {"kind": "bullet", "runs": [("Functional AI-powered email security prototype.", False)]},
    {"kind": "bullet", "runs": [("Gmail and Outlook opened-message protection.", False)]},
    {"kind": "bullet", "runs": [("Original email authentication analysis.", False)]},
    {"kind": "bullet", "runs": [("Explainable phishing classification.", False)]},
    {"kind": "bullet", "runs": [("Human-readable and technical investigation reports.", False)]},
    {"kind": "bullet", "runs": [("Integrated security monitoring and incident management.", False)]},
    BLANK(4),
    H("Evaluation Metrics"),
    {"kind": "bullet", "runs": [("Model accuracy: ", False), ("97.16%", True), (".", False)]},
    {"kind": "bullet", "runs": [("Precision: ", False), ("95.14%", True), (";   Recall: ", False), ("97.74%", True), (".", False)]},
    {"kind": "bullet", "runs": [("F1-score: ", False), ("96.42%", True), (";   ROC-AUC: ", False), ("99.57%", True), (".", False)]},
    {"kind": "bullet", "runs": [("Historical dataset: ", False), ("18,634", True), (" emails.", False)]},
    {"kind": "bullet", "runs": [("Automated backend tests: ", False), ("195 passed", True), (";   coverage: ", False), ("87%", True), (".", False)]},
    {"kind": "bullet", "runs": [("Frontend build and GitHub CI: ", False), ("Passed", True), (".", False)]},
    BLANK(4),
    {"kind": "plain", "runs": [("Note: model metrics are from the existing classifier's held-out test dataset. "
                                "Automated tests measure software behaviour, not phishing detection accuracy.", False)],
     "size": 13},
], max_pt=17, plain_t=0, bullet_t=1, max_h=6280000)

# ==========================================================================
# SLIDE 18 - Project Timeline
# ==========================================================================
s18 = SLIDES[17]
tl = None
for sh in s18.shapes:
    if sh.has_table:
        tl = sh.table
rows = [
    ("August", "Literature survey, problem identification and requirements"),
    ("September", "System design, cybersecurity architecture and feature planning"),
    ("October", "Phishing dataset preparation and classifier development"),
    ("November", "Backend, frontend, monitoring and threat intelligence integration"),
    ("December", "Gemini investigation, email authentication, testing, documentation and presentation"),
]
for i, (m, act) in enumerate(rows, start=1):
    set_cell(tl.cell(i, 0), m)
    set_cell(tl.cell(i, 1), act)

# ==========================================================================
# SLIDE 19 - References
# ==========================================================================
s19 = SLIDES[18]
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
rebuild(shape(s19, 2), [{"kind": "bullet", "runs": r, "spc": 3} for r in REFS],
        max_pt=16, bullet_t=0, max_h=4401205)

# ==========================================================================
# SLIDE 20 - Conclusion
# ==========================================================================
s20 = SLIDES[19]
rebuild(shape(s20, 2), [
    {"kind": "plain", "runs": [("ThreatIQ is a hybrid AI cybersecurity platform integrating phishing detection, email "
      "authentication, explainable machine learning, threat intelligence and AI-assisted "
      "security investigation.", False)]},
    {"kind": "plain", "runs": [("The Phase-I prototype includes a trained phishing classifier, Gmail and Outlook browser "
      "extension, email authentication engine, security dashboard and human-readable "
      "investigation reports. The backend has passed 195 automated tests.", False)], "spc": 8},
    {"kind": "plain", "runs": [("Future development will focus on deeper mailbox integration, stronger phishing campaign "
      "intelligence, additional real-world evaluation and production deployment.", False)], "spc": 8},
    {"kind": "plain", "runs": [("Our goal is to make cybersecurity detection and investigation more understandable, "
      "accessible and evidence-driven.", False)], "spc": 8},
], max_pt=18, plain_t=0, max_h=3600000)

# ==========================================================================
# SLIDE 21 - Future Scope
# ==========================================================================
s21 = SLIDES[20]
FUT = [
    ("1. Advanced Email Integration: ",
     "Gmail API and Microsoft Graph integration for authorized automatic inbox monitoring."),
    ("2. Enhanced Phishing Detection: ",
     "Transformer-based semantic analysis, sender impersonation, QR code and attachment intelligence."),
    ("3. Phishing Campaign Intelligence: ",
     "Correlate shared domains, similar emails and historical indicators to identify potential coordinated campaigns."),
    ("4. Adaptive Security Intelligence: ",
     "Analyst feedback, security memory, controlled model retraining and advanced cybersecurity risk optimization."),
]
blocks = []
for i, (lead, body) in enumerate(FUT):
    blocks.append({"kind": "plain", "runs": [(lead, True), (body, False)],
                   "spc": 0 if i == 0 else 14})
rebuild(shape(s21, 2), blocks, max_pt=18, plain_t=0, max_h=4259483)

# ==========================================================================
PRS.save(DST)
print("saved", DST)
