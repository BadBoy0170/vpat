"""Server-side PDF report generator using ReportLab — produces real text-based PDFs."""
from io import BytesIO
from datetime import datetime
from xml.sax.saxutils import escape

from database.queries.evidence import finding_key
from reporter.report_data import (
    SEVERITY_ORDER, build_retest, has_web_data, index_findings, location_of, merged_web_findings,
    normalize_severity, overall_risk, remediation_for, remediation_roadmap, split_by_status,
)
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.enums import TA_CENTER, TA_RIGHT
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (
    Image,
    SimpleDocTemplate, Table, TableStyle,
    Paragraph, Spacer, HRFlowable, KeepTogether, PageBreak, CondPageBreak,
)
from reportlab.platypus.tableofcontents import TableOfContents

# ── Palette ────────────────────────────────────────────────────────────────────
PRIMARY   = colors.HexColor("#1f6feb")
PRIMARY_D = colors.HexColor("#0d419d")
BG_ROW    = colors.HexColor("#f6f8fa")
BORDER    = colors.HexColor("#d0d7de")
TEXT      = colors.HexColor("#24292f")
MUTED     = colors.HexColor("#57606a")
WHITE     = colors.white

SEV_COLORS = {
    "Critical": (colors.HexColor("#cf222e"), colors.HexColor("#FFEBE9")),
    "High":     (colors.HexColor("#bc4c00"), colors.HexColor("#FFF8C5")),
    "HIGH":     (colors.HexColor("#bc4c00"), colors.HexColor("#FFF8C5")),
    "Medium":   (colors.HexColor("#9a6700"), colors.HexColor("#fff3c4")),
    "MEDIUM":   (colors.HexColor("#9a6700"), colors.HexColor("#fff3c4")),
    "Low":      (colors.HexColor("#1a7f37"), colors.HexColor("#DAFBE1")),
    "LOW":      (colors.HexColor("#1a7f37"), colors.HexColor("#DAFBE1")),
}

PAGE_W, PAGE_H = A4
MARGIN    = 15 * mm
CONTENT_W = PAGE_W - 2 * MARGIN
CVE_ROWS_PER_CHUNK = 12
CHART_GAP = 5 * mm
CHART_W = (CONTENT_W - CHART_GAP) / 2

BAR_COLORS = [
    colors.HexColor("#58a6ff"),
    colors.HexColor("#3fb950"),
    colors.HexColor("#bf91f3"),
    colors.HexColor("#f0883e"),
    colors.HexColor("#f85149"),
    colors.HexColor("#79c0ff"),
    colors.HexColor("#d29922"),
]


# ── Styles ────────────────────────────────────────────────────────────────────

def _styles():
    return {
        "banner_title": ParagraphStyle("bt", fontName="Helvetica-Bold", fontSize=18,
                                       textColor=WHITE, spaceAfter=3),
        "banner_meta":  ParagraphStyle("bm", fontName="Helvetica", fontSize=8.5,
                                       textColor=colors.HexColor("#c8d3e0"), leading=14),
        "h2":           ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=11,
                                       textColor=PRIMARY, spaceBefore=6, spaceAfter=3),
        "sub_head":     ParagraphStyle("sh", fontName="Helvetica-Bold", fontSize=8.5,
                                       textColor=TEXT, spaceBefore=4, spaceAfter=2, keepWithNext=1),
        "body":         ParagraphStyle("body", fontName="Helvetica", fontSize=8,
                                       textColor=TEXT, leading=11),
        "code":         ParagraphStyle("code", fontName="Courier", fontSize=7.5,
                                       textColor=TEXT, leading=11),
        "bold":         ParagraphStyle("bold", fontName="Helvetica-Bold", fontSize=8,
                                       textColor=TEXT),
        "muted":        ParagraphStyle("muted", fontName="Helvetica", fontSize=7.5,
                                       textColor=MUTED),
        "stat_num":     ParagraphStyle("sn", fontName="Helvetica-Bold", fontSize=22,
                           textColor=PRIMARY, alignment=TA_CENTER, leading=24, spaceAfter=2),
        "stat_lbl":     ParagraphStyle("sl", fontName="Helvetica", fontSize=7.5,
                           textColor=MUTED, alignment=TA_CENTER, leading=9),
        "cover_title":  ParagraphStyle("ct", fontName="Helvetica-Bold", fontSize=26,
                                       textColor=PRIMARY_D, leading=32),
        "cover_sub":    ParagraphStyle("cs", fontName="Helvetica", fontSize=14, textColor=MUTED),
        "toc_title":    ParagraphStyle("tt", fontName="Helvetica-Bold", fontSize=14, textColor=PRIMARY),
        "risk_value":   ParagraphStyle("rv", fontName="Helvetica-Bold", fontSize=15,
                                       alignment=TA_CENTER, leading=18),
        "footer":       ParagraphStyle("ft", fontName="Helvetica", fontSize=7,
                                       textColor=MUTED, alignment=TA_RIGHT),
    }


# ── Table helpers ─────────────────────────────────────────────────────────────

def _base_tbl_style():
    return [
        # Header row
        ("BACKGROUND",    (0, 0), (-1, 0),  PRIMARY),
        ("TEXTCOLOR",     (0, 0), (-1, 0),  WHITE),
        ("FONTNAME",      (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",      (0, 0), (-1, 0),  8),
        ("TOPPADDING",    (0, 0), (-1, 0),  5),
        ("BOTTOMPADDING", (0, 0), (-1, 0),  5),
        # Body rows
        ("FONTNAME",      (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE",      (0, 1), (-1, -1), 8),
        ("TOPPADDING",    (0, 1), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 4),
        ("LEFTPADDING",   (0, 0), (-1, -1), 6),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 6),
        ("VALIGN",        (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, BG_ROW]),
        ("GRID",          (0, 0), (-1, -1), 0.4, BORDER),
    ]


def _make_table(rows, col_widths):
    # Keep row-level integrity so long descriptions don't split awkwardly.
    t = Table(rows, colWidths=col_widths, repeatRows=1, splitByRow=1)
    t.setStyle(TableStyle(_base_tbl_style()))
    return t


def _apply_sev_colors(table, findings_list, sev_col_index=1, start_row=1):
    """Apply severity background color to individual cells."""
    for i, item in enumerate(findings_list, start=start_row):
        sev = item.get("severity", "")
        if sev in SEV_COLORS:
            _, bg = SEV_COLORS[sev]
            table.setStyle(TableStyle([
                ("BACKGROUND", (sev_col_index, i), (sev_col_index, i), bg),
                ("TEXTCOLOR",  (sev_col_index, i), (sev_col_index, i), SEV_COLORS[sev][0]),
                ("FONTNAME",   (sev_col_index, i), (sev_col_index, i), "Helvetica-Bold"),
            ]))


def _sev_text(sev):
    return sev or "N/A"


def _chunked(items, size):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def _section(title, S):
    return [
        CondPageBreak(45 * mm),
        Paragraph(title, S["h2"]),
        HRFlowable(width=CONTENT_W, thickness=0.5, color=PRIMARY, spaceAfter=3),
    ]


def _normalize_sev(sev):
    value = (sev or "N/A").upper()
    if value == "CRITICAL":
        return "Critical"
    if value == "HIGH":
        return "High"
    if value == "MEDIUM":
        return "Medium"
    if value == "LOW":
        return "Low"
    return "N/A"


def _count_by(items, key_fn):
    counts = {}
    for item in items:
        key = key_fn(item) or "Unknown"
        counts[key] = counts.get(key, 0) + 1
    return counts


def _score_bucket(score):
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "N/A"
    if value < 3:
        return "0-3"
    if value < 5:
        return "3-5"
    if value < 7:
        return "5-7"
    if value < 9:
        return "7-9"
    return "9-10"


def _trim_label(text, limit=18):
    text = str(text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _plain(value):
    return escape("" if value is None else str(value))


def _chart_colors(items, color_map=None):
    fills = []
    for idx, (label, _) in enumerate(items):
        fills.append((color_map or {}).get(label, BAR_COLORS[idx % len(BAR_COLORS)]))
    return fills


def _bar_chart(title, items, *, width=CHART_W, color_map=None, max_items=6):
    items = [(str(label), int(value)) for label, value in items if value is not None][:max_items]
    row_h = 18
    top_pad = 30
    bottom_pad = 14
    height = top_pad + max(len(items), 1) * row_h + bottom_pad
    drawing = Drawing(width, height)

    drawing.add(Rect(0, 0, width, height, fillColor=BG_ROW, strokeColor=BORDER, strokeWidth=0.6, rx=6, ry=6))
    drawing.add(String(10, height - 18, title, fontName="Helvetica-Bold", fontSize=9, fillColor=TEXT))

    if not items:
        drawing.add(String(10, height - 40, "No data available", fontName="Helvetica", fontSize=8, fillColor=MUTED))
        return drawing

    fills = _chart_colors(items, color_map=color_map)
    label_w = 72
    value_w = 20
    bar_x = 10 + label_w
    bar_w = width - bar_x - value_w - 14
    max_value = max(value for _, value in items) or 1
    y = height - top_pad - 1

    for idx, ((label, value), fill) in enumerate(zip(items, fills)):
        y -= row_h
        drawing.add(String(10, y + 3, _trim_label(label), fontName="Helvetica", fontSize=7.5, fillColor=MUTED))
        drawing.add(Rect(bar_x, y, bar_w, 10, fillColor=WHITE, strokeColor=BORDER, strokeWidth=0.3))
        fill_w = 0 if value <= 0 else max(10, (bar_w * value) / max_value)
        drawing.add(Rect(bar_x, y, min(fill_w, bar_w), 10, fillColor=fill, strokeColor=fill, strokeWidth=0))
        drawing.add(String(bar_x + bar_w + 6, y + 2, str(value), fontName="Helvetica-Bold", fontSize=7.5, fillColor=TEXT))

    return drawing


def _chart_grid(charts):
    if not charts:
        return []
    rows = []
    for i in range(0, len(charts), 2):
        row = charts[i:i + 2]
        if len(row) == 1:
            row = [row[0], Spacer(CHART_W, 1)]
        rows.append(row)
    grid = Table(rows, colWidths=[CHART_W, CHART_W], hAlign="LEFT")
    grid.setStyle(TableStyle([
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), CHART_GAP),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    return [grid]


# ── Page footer ───────────────────────────────────────────────────────────────

def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(MUTED)
    label = getattr(doc, "classification", "") or "Confidential"
    canvas.drawString(MARGIN, 9 * mm, f"VAPT Report — {label}")
    canvas.drawRightString(
        PAGE_W - MARGIN, 9 * mm,
        f"Page {doc.page}"
    )
    canvas.setStrokeColor(BORDER)
    canvas.setLineWidth(0.4)
    canvas.line(MARGIN, 11 * mm, PAGE_W - MARGIN, 11 * mm)
    canvas.restoreState()


# ── Main generator ────────────────────────────────────────────────────────────

def _screenshot_flowables(shot, S):
    """Embed a tester screenshot, scaled to fit inside the details column."""
    try:
        reader = ImageReader(BytesIO(shot["data"]))
        width, height = reader.getSize()
    except Exception:
        return []
    max_w, max_h = CONTENT_W - 60 * mm, 75 * mm
    scale = min(max_w / width, max_h / height, 1)
    items = []
    if shot.get("caption"):
        items.append(Paragraph(f"<b>Screenshot:</b> {_plain(shot['caption'])}", S["body"]))
    else:
        items.append(Paragraph("<b>Screenshot evidence:</b>", S["body"]))
    items.append(Image(BytesIO(shot["data"]), width=width * scale, height=height * scale, hAlign="LEFT"))
    return items


# ── Report structure helpers ──────────────────────────────────────────────────

STATUS_COLORS = {
    "Open": MUTED,
    "Confirmed": colors.HexColor("#cf222e"),
    "Accepted Risk": colors.HexColor("#9a6700"),
    "Fixed": colors.HexColor("#1a7f37"),
    "False Positive": MUTED,
}
RISK_COLORS = {
    "Critical": "#cf222e", "High": "#bc4c00", "Medium": "#9a6700",
    "Low": "#1a7f37", "Informational": "#57606a", "None identified": "#1a7f37",
}
RISK_REASON = {
    "Critical": "at least one critical issue could lead to serious compromise and needs immediate action",
    "High": "high-severity issues were found that an attacker could realistically exploit",
    "Medium": "moderate issues were found that weaken the security posture and should be scheduled for remediation",
    "Low": "only low-severity issues were found",
    "Informational": "only informational observations were recorded",
    "None identified": "no vulnerabilities were identified within the tested scope",
}
SEVERITY_DEFINITIONS = [
    ("Critical", "Directly exploitable with severe impact (full compromise, mass data exposure). Fix immediately."),
    ("High", "Exploitable weakness with significant impact on confidentiality, integrity or availability."),
    ("Medium", "Weakness that requires specific conditions or limited access, or has moderate impact."),
    ("Low", "Minor weakness or hardening gap with limited direct impact."),
]
DEFAULT_LIMITATIONS = (
    "Testing was largely automated and reflects the state of the target at the time of the scan. "
    "The absence of a finding does not prove the absence of a vulnerability. Findings marked "
    "Confirmed were verified by the tester; others should be validated before remediation."
)
MAX_SHOTS_PER_FINDING = 5


def _hex(color):
    return "#" + color.hexval()[2:]


def _sev_colors(sev):
    return SEV_COLORS.get(normalize_severity(sev), (MUTED, BG_ROW))


def _fmt_date(value):
    try:
        return datetime.fromisoformat(str(value)).strftime("%d %B %Y")
    except (TypeError, ValueError):
        return str(value or "")


def _multiline(text, limit):
    text = str(text or "")
    suffix = " …(truncated)" if len(text) > limit else ""
    return _plain(text[:limit]).replace("\n", "<br/>") + suffix


def _line_paragraphs(text, limit, S):
    """One paragraph per line so long tester text can split across pages."""
    lines = [ln.strip() for ln in str(text or "")[:limit].splitlines() if ln.strip()]
    return [Paragraph(_plain(ln), ParagraphStyle("ln", parent=S["body"], leftIndent=6)) for ln in lines]


def _label_table(rows, label_w=30 * mm):
    t = Table(rows, colWidths=[label_w, CONTENT_W - label_w], splitByRow=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), BG_ROW),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    return t


def _cover_page(project, meta, period, S):
    client = meta.get("client_name") or project.get("name") or project["target"]
    rows = [
        ["Client", client],
        ["Target", project["target"]],
        ["Report version", meta.get("report_version") or "1.0"],
        ["Test period", period],
        ["Prepared by", meta.get("tester_name") or "Not specified"],
        ["Report date", datetime.utcnow().strftime("%d %B %Y")],
        ["Classification", meta.get("classification") or "Confidential"],
    ]
    table = _label_table([[Paragraph(f"<b>{a}</b>", S["body"]), Paragraph(_plain(b), S["body"])] for a, b in rows])
    return [
        Spacer(1, 45 * mm),
        Paragraph("Vulnerability Assessment &amp;<br/>Penetration Test Report", S["cover_title"]),
        HRFlowable(width=CONTENT_W, thickness=1.2, color=PRIMARY, spaceBefore=4, spaceAfter=8),
        Paragraph(_plain(client), S["cover_sub"]),
        Spacer(1, 18 * mm),
        table,
        PageBreak(),
    ]


def _toc(S):
    toc = TableOfContents()
    toc.levelStyles = [ParagraphStyle("toc0", fontName="Helvetica", fontSize=9.5, leading=16)]
    return [Paragraph("Table of Contents", S["toc_title"]), Spacer(1, 3 * mm), toc, PageBreak()]


def _exec_summary(project, meta, counts, entries, ids, roadmap, annotations, n_ports, n_cves, n_false_pos, S):
    risk = overall_risk([e["finding"] for e in entries])
    total = len(entries)
    story = _section("Executive Summary", S)

    cells = [[Paragraph("OVERALL RISK", S["stat_lbl"])] + [Paragraph(s.upper(), S["stat_lbl"]) for s in SEVERITY_ORDER[:4]]]
    cells.append([Paragraph(f'<font color="{RISK_COLORS.get(risk, "#57606a")}">{_plain(risk)}</font>', S["risk_value"])] + [
        Paragraph(f'<font color="{_hex(_sev_colors(s)[0])}">{counts.get(s, 0)}</font>', S["stat_num"])
        for s in SEVERITY_ORDER[:4]
    ])
    summary = Table(cells, colWidths=[CONTENT_W * 0.28] + [CONTENT_W * 0.18] * 4)
    summary.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.5, BORDER), ("INNERGRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("BACKGROUND", (0, 0), (-1, -1), BG_ROW), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story += [summary, Spacer(1, 4 * mm)]

    client = meta.get("client_name")
    breakdown = ", ".join(f"{counts[s]} {s.lower()}" for s in SEVERITY_ORDER[:4] if counts.get(s))
    text = (f"This report presents the results of a security assessment of <b>{_plain(project['target'])}</b>"
            f"{' for ' + _plain(client) if client else ''}. ")
    if total:
        text += f"The assessment recorded <b>{total}</b> finding{'s' if total != 1 else ''} ({breakdown or 'unrated'}). "
    else:
        text += "No web vulnerabilities were recorded. "
    text += f"The overall risk is rated <b>{_plain(risk)}</b> because {RISK_REASON[risk]}."
    extra = []
    if n_ports:
        extra.append(f"{n_ports} open port{'s' if n_ports != 1 else ''}")
    if n_cves:
        extra.append(f"{n_cves} CVE{'s' if n_cves != 1 else ''}")
    if extra:
        text += f" The scan also recorded {' and '.join(extra)}, detailed later in this report."
    if n_false_pos:
        text += f" {n_false_pos} finding{'s were' if n_false_pos != 1 else ' was'} reviewed and excluded as false positive."
    story += [Paragraph(text, S["body"]), Spacer(1, 4 * mm)]

    if entries:
        story.append(Paragraph("Most significant findings", S["sub_head"]))
        rows = [["ID", "Finding", "Severity", "Affected location"]]
        for e in entries[:3]:
            f = e["finding"]
            rows.append([Paragraph(e["id"], S["bold"]), Paragraph(_plain(f.get("type")), S["body"]),
                         Paragraph(normalize_severity(f.get("severity")), S["bold"]),
                         Paragraph(_plain(location_of(f, project["target"])), S["body"])])
        table = _make_table(rows, [22 * mm, 55 * mm, 22 * mm, CONTENT_W - 99 * mm])
        for i, e in enumerate(entries[:3], start=1):
            fg, bg = _sev_colors(e["finding"].get("severity"))
            table.setStyle(TableStyle([("BACKGROUND", (2, i), (2, i), bg)]))
        story += [table, Spacer(1, 4 * mm)]

        status_counts = _count_by(entries, lambda e: (annotations.get(e["key"]) or {}).get("status", "Open"))
        story.append(Paragraph("Remediation status: " + ", ".join(
            f"{n} {s.lower()}" for s, n in sorted(status_counts.items())), S["muted"]))
        story.append(Spacer(1, 3 * mm))

    if roadmap:
        story.append(Paragraph("Recommended next steps", S["sub_head"]))
        for item in roadmap[:4]:
            ref = f" ({', '.join(item['ids'][:4])})" if item["ids"] else ""
            story.append(Paragraph(
                f"• <b>{_plain(item['priority'])} ({_plain(item['timeline'])}):</b> "
                f"{_plain(item['type'])}{_plain(ref)} — {_plain(item['action'])}", S["body"]))
            story.append(Spacer(1, 1.5 * mm))
    story.append(PageBreak())
    return story


def _scope_section(project, meta, mods_str, period, S):
    story = _section("Scope &amp; Methodology", S)
    rows = [
        ["In scope", meta.get("in_scope") or project["target"]],
        ["Out of scope", meta.get("out_of_scope") or "None specified"],
        ["Test period", period],
        ["Modules used", mods_str],
        ["Standards", "OWASP Top 10 (2021), OWASP Web Security Testing Guide, CVSS v3.1 severity scoring"],
    ]
    if meta.get("methodology_notes"):
        rows.append(["Methodology", meta["methodology_notes"]])
    rows.append(["Limitations", meta.get("limitations") or DEFAULT_LIMITATIONS])
    story.append(_label_table([[Paragraph(f"<b>{a}</b>", S["body"]), Paragraph(_multiline(b, 1500), S["body"])]
                               for a, b in rows]))
    story.append(Paragraph("Severity ratings", S["sub_head"]))
    defs = [["Severity", "Meaning"]] + [[Paragraph(a, S["bold"]), Paragraph(b, S["body"])] for a, b in SEVERITY_DEFINITIONS]
    table = _make_table(defs, [25 * mm, CONTENT_W - 25 * mm])
    for i, (sev, _) in enumerate(SEVERITY_DEFINITIONS, start=1):
        table.setStyle(TableStyle([("BACKGROUND", (0, i), (0, i), _sev_colors(sev)[1])]))
    story += [table, Spacer(1, 4 * mm)]
    return story


def _findings_index(entries, annotations, default_location, S):
    story = _section("Findings Summary", S)
    if not entries:
        return story + [Paragraph("No web vulnerabilities detected.", S["muted"]), Spacer(1, 3 * mm)]
    rows = [["ID", "Finding", "Severity", "Status", "Location"]]
    for e in entries:
        f = e["finding"]
        rows.append([
            Paragraph(e["id"], S["bold"]), Paragraph(_plain(f.get("type")), S["body"]),
            Paragraph(normalize_severity(f.get("severity")), S["bold"]),
            Paragraph((annotations.get(e["key"]) or {}).get("status", "Open"), S["body"]),
            Paragraph(_plain(location_of(f, default_location)), S["body"]),
        ])
    table = _make_table(rows, [20 * mm, 48 * mm, 20 * mm, 24 * mm, CONTENT_W - 112 * mm])
    for i, e in enumerate(entries, start=1):
        table.setStyle(TableStyle([("BACKGROUND", (2, i), (2, i), _sev_colors(e["finding"].get("severity"))[1])]))
    return story + [table, Spacer(1, 4 * mm)]


def _finding_card(entry, annotations, evidence_files, default_location, S):
    f, key = entry["finding"], entry["key"]
    ann = annotations.get(key) or {}
    status = ann.get("status", "Open")
    sev = normalize_severity(f.get("severity"))
    fg, bg = _sev_colors(sev)
    status_color = _hex(STATUS_COLORS.get(status, MUTED))

    head = Table([[
        Paragraph(f"<b>{entry['id']}</b>", S["body"]),
        Paragraph(f"<b>{_plain(f.get('type'))}</b>", S["body"]),
        Paragraph(f'<font color="{_hex(fg)}"><b>{sev}</b></font>', S["body"]),
        Paragraph(f'<font color="{status_color}"><b>{_plain(status)}</b></font>', S["body"]),
    ]], colWidths=[22 * mm, CONTENT_W - 78 * mm, 24 * mm, 32 * mm])
    head.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), BG_ROW), ("BACKGROUND", (2, 0), (2, 0), bg),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER), ("LINEBELOW", (0, 0), (-1, -1), 1.2, fg),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))

    def row(label, value, style="body"):
        return [Paragraph(f"<b>{label}:</b>", S["body"]), Paragraph(value, S[style])]

    parameter = f.get("parameter") or f.get("parameter_name") or "Not recorded"
    payload = f.get("payload") or f.get("test_payload") or "Not recorded"
    evidence = f.get("evidence") or f.get("response_snippet") or f.get("description") or "Not recorded"
    rows = [row("Location", _plain(location_of(f, default_location))),
            row("Method", _plain(f.get("method") or "Not recorded"))]
    if f.get("header"):
        rows.append(row("Header", _plain(f["header"])))
    rows += [
        row("Parameter", _plain(parameter)),
        row("Payload", _multiline(payload, 400), "code"),
        row("Evidence", _multiline(evidence, 1000)),
    ]
    refs = [str(f[k]) for k in ("cwe_id", "owasp_category") if f.get(k)]
    if f.get("cvss_score"):
        refs.insert(0, f"CVSS {f['cvss_score']}")
    if refs:
        rows.append(row("Reference", _plain(" · ".join(refs))))
    rows.append(row("Remediation", _multiline(remediation_for(f), 700)))

    block = [head, _label_table(rows)]
    steps = _line_paragraphs(ann.get("steps"), 4000, S)
    if steps:
        block += [Paragraph("Steps to reproduce", S["sub_head"])] + steps
    notes = _line_paragraphs(ann.get("notes"), 3000, S)
    if notes:
        block += [Paragraph("Tester notes", S["sub_head"])] + notes

    story = [KeepTogether(block[:2])] + block[2:]
    for shot in evidence_files.get(key, [])[:MAX_SHOTS_PER_FINDING]:
        story += _screenshot_flowables(shot, S)
    story.append(Spacer(1, 5 * mm))
    return story


def _retest_section(retest, ids, default_location, S):
    story = _section("Retest Summary", S)
    story.append(Paragraph(
        f"Baseline scan: <b>{_fmt_date(retest['baseline'].get('timestamp'))}</b> &nbsp;→&nbsp; "
        f"current scan: <b>{_fmt_date(retest['current'].get('timestamp'))}</b>", S["body"]))
    story.append(Spacer(1, 2 * mm))
    groups = [("Fixed since baseline", "fixed", "#1a7f37"), ("Still open", "persisting", "#bc4c00"),
              ("New findings", "new", "#cf222e")]
    counts = Table([[Paragraph(f'<font color="{c}">{len(retest[k])}</font>', S["stat_num"]) for _, k, c in groups],
                    [Paragraph(label.upper(), S["stat_lbl"]) for label, _, _ in groups]],
                   colWidths=[CONTENT_W / 3] * 3)
    counts.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.5, BORDER), ("INNERGRID", (0, 0), (-1, -1), 0.5, BORDER),
                                ("BACKGROUND", (0, 0), (-1, -1), BG_ROW)]))
    story += [counts, Spacer(1, 3 * mm)]
    for label, key, _ in groups:
        items = retest[key]
        if not items:
            continue
        story.append(Paragraph(label, S["sub_head"]))
        rows = [["ID", "Finding", "Severity", "Location"]]
        for f in items[:25]:
            rows.append([Paragraph(ids.get(finding_key(f), "—") if key != "fixed" else "—", S["bold"]),
                         Paragraph(_plain(f.get("type")), S["body"]),
                         Paragraph(normalize_severity(f.get("severity")), S["bold"]),
                         Paragraph(_plain(location_of(f, default_location)), S["body"])])
        story.append(_make_table(rows, [20 * mm, 55 * mm, 22 * mm, CONTENT_W - 97 * mm]))
        if len(items) > 25:
            story.append(Paragraph(f"…and {len(items) - 25} more.", S["muted"]))
    story.append(Spacer(1, 4 * mm))
    return story


def _roadmap_section(roadmap, S):
    story = _section("Remediation Roadmap", S)
    if not roadmap:
        return story + [Paragraph("No remediation actions required.", S["muted"])]
    rows = [["Priority", "Finding", "Recommended action"]]
    for item in roadmap:
        ids = ", ".join(item["ids"][:6]) + ("…" if len(item["ids"]) > 6 else "")
        rows.append([
            Paragraph(f"<b>{_plain(item['priority'])}</b><br/>{_plain(item['timeline'])}", S["body"]),
            Paragraph(f"<b>{_plain(item['type'])}</b><br/>{item['count']} finding(s) · {_plain(ids)}", S["body"]),
            Paragraph(_plain(item["action"]), S["body"]),
        ])
    table = _make_table(rows, [30 * mm, 50 * mm, CONTENT_W - 80 * mm])
    for i, item in enumerate(roadmap, start=1):
        table.setStyle(TableStyle([("BACKGROUND", (0, i), (0, i), _sev_colors(item["severity"])[1])]))
    return story + [table, Spacer(1, 4 * mm)]


def _false_positive_appendix(false_positives, ids, annotations, S):
    story = _section("Appendix — Findings Excluded as False Positives", S)
    rows = [["ID", "Finding", "Location", "Tester note"]]
    for f in false_positives:
        key = finding_key(f)
        rows.append([Paragraph(ids.get(key, "—"), S["bold"]), Paragraph(_plain(f.get("type")), S["body"]),
                     Paragraph(_plain(location_of(f)), S["body"]),
                     Paragraph(_multiline((annotations.get(key) or {}).get("notes") or "—", 300), S["body"])])
    return story + [_make_table(rows, [20 * mm, 45 * mm, 50 * mm, CONTENT_W - 115 * mm])]


class _ReportDoc(SimpleDocTemplate):
    """Registers section headings so the table of contents can be built."""

    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph) and flowable.style.name == "h2":
            self.notify("TOCEntry", (0, flowable.getPlainText(), self.page))


def generate_pdf(project: dict) -> bytes:
    evidence_files = project.get("evidence_files") or {}
    buf = BytesIO()
    doc = _ReportDoc(
        buf, pagesize=A4,
        leftMargin=MARGIN, rightMargin=MARGIN,
        topMargin=MARGIN,  bottomMargin=18 * mm,
        title=f"VAPT Report — {project['target']}",
        author="VAPT Toolkit",
    )
    S = _styles()
    story = []

    cfg      = project.get("config", {})
    res      = project.get("results", {})
    created  = datetime.fromisoformat(project["created_at"]).strftime("%B %d, %Y  %H:%M UTC")
    name     = project.get("name", project["target"])

    # Build modules string
    if cfg.get("full_scan"):
        mods_str = "Recon  ·  Port Scan  ·  CVE Lookup  ·  Web Vulns"
    else:
        parts = []
        if cfg.get("recon"):  parts.append("Recon")
        if cfg.get("ports"):  parts.append(f"Port Scan ({cfg.get('port_range','?')})")
        if cfg.get("version_detect"): parts.append("Version Detection")
        if cfg.get("cve"):    parts.append("CVE Lookup")
        if cfg.get("web"):    parts.append(f"Web Vulns (depth {cfg.get('web_depth',1)})")
        mods_str = "  ·  ".join(parts) or "N/A"

    # ── Report data ───────────────────────────────────────────────────────────
    meta = project.get("report_meta") or {}
    annotations = project.get("annotations") or {}
    scans = project.get("scans") or []
    latest_ts = (scans[-1].get("timestamp") if scans else None) or project["created_at"]
    period = (
        f"{_fmt_date(meta['test_start'])} – {_fmt_date(meta['test_end'])}"
        if meta.get("test_start") and meta.get("test_end") else _fmt_date(latest_ts)
    )
    doc.classification = meta.get("classification") or ""

    all_findings = merged_web_findings(res)
    entries_all, ids = index_findings(all_findings)
    reportable, false_positives = split_by_status(all_findings, annotations)
    reportable_keys = {finding_key(f) for f in reportable}
    entries = [e for e in entries_all if e["key"] in reportable_keys]
    fp_unique = [e["finding"] for e in entries_all if e["key"] not in reportable_keys]
    sev_counts = _count_by(reportable, lambda f: normalize_severity(f.get("severity")))
    roadmap = remediation_roadmap(reportable, ids)
    retest = build_retest(scans, project.get("baseline_scan_id"), annotations) if len(scans) > 1 else None

    n_ports_total = len(res.get("ports", {}).get("open_ports", []))
    n_cves_total = res.get("cve", {}).get("total_cves", 0)

    story += _cover_page(project, meta, period, S)
    story += _toc(S)
    story += _exec_summary(project, meta, sev_counts, entries, ids, roadmap, annotations,
                           n_ports_total, n_cves_total, len(fp_unique), S)
    story += _scope_section(project, meta, mods_str, period, S)
    story += _findings_index(entries, annotations, project["target"], S)
    if retest:
        story += _retest_section(retest, ids, project["target"], S)

    # ── Summary stats ─────────────────────────────────────────────────────────
    n_sub  = len(res.get("recon", {}).get("subdomains", []))
    n_port = len(res.get("ports", {}).get("open_ports", []))
    n_cve  = res.get("cve",  {}).get("total_cves", 0)
    n_web  = len(reportable)

    def stat(n, lbl):
        return [Paragraph(str(n), S["stat_num"]), Paragraph(lbl, S["stat_lbl"])]

    stats = Table(
        [[stat(n_sub, "Subdomains"), stat(n_port, "Open Ports"),
          stat(n_cve, "CVEs"),       stat(n_web, "Web Findings")]],
        colWidths=[CONTENT_W / 4] * 4,
    )
    stats.setStyle(TableStyle([
        ("BOX",           (0, 0), (-1, -1), 0.5, BORDER),
        ("INNERGRID",     (0, 0), (-1, -1), 0.5, BORDER),
        ("BACKGROUND",    (0, 0), (-1, -1), BG_ROW),
        ("TOPPADDING",    (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(stats)
    story.append(Spacer(1, 6 * mm))

    # ── Visual summary ────────────────────────────────────────────────────────
    summary_chart = _bar_chart(
        "Overview Metrics",
        [
            ("Subdomains", n_sub),
            ("Open Ports", n_port),
            ("CVEs", n_cve),
            ("Web Findings", n_web),
        ],
    )
    story += _section("Assessment Overview", S)
    story += _chart_grid([summary_chart])
    story.append(Spacer(1, 2 * mm))

    # ── Recon ─────────────────────────────────────────────────────────────────
    recon = res.get("recon")
    if recon:
        story += _section("Reconnaissance — Subdomains", S)

        # Root domain info
        root = recon.get("root", {})
        if root.get("a") or root.get("ns") or root.get("mx"):
            root_rows = []
            if root.get("a"):  root_rows.append(["Root A",  ", ".join(root["a"])])
            if root.get("ns"): root_rows.append(["NS",      ", ".join(root["ns"])])
            if root.get("mx"): root_rows.append(["MX",      ", ".join(root["mx"])])
            rt = Table(root_rows, colWidths=[25 * mm, CONTENT_W - 25 * mm])
            rt.setStyle(TableStyle([
                ("FONTNAME",      (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE",      (0, 0), (-1, -1), 8),
                ("TOPPADDING",    (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LEFTPADDING",   (0, 0), (-1, -1), 6),
                ("TEXTCOLOR",     (0, 0), (0, -1), MUTED),
                ("BACKGROUND",    (0, 0), (-1, -1), BG_ROW),
                ("BOX",           (0, 0), (-1, -1), 0.4, BORDER),
                ("INNERGRID",     (0, 0), (-1, -1), 0.4, BORDER),
            ]))
            story.append(rt)
            story.append(Spacer(1, 3 * mm))

        subs = recon.get("subdomains", [])
        if subs:
            direct = sum(1 for s in subs if not s.get("cdn"))
            behind = len(subs) - direct
            source_counts = _count_by(subs, lambda s: s.get("source") or "brute")
            story += _chart_grid([
                _bar_chart("Direct vs CDN Exposure", [("Direct", direct), ("Behind CDN", behind)]),
                _bar_chart("Discovery Sources", sorted(source_counts.items(), key=lambda item: (-item[1], item[0]))),
            ])
            rows = [["Subdomain", "IPv4", "IPv6", "CNAME", "CDN / Hosting"]]
            for s in subs:
                ipv4 = ", ".join(s.get("ipv4") or s.get("ips") or []) or "—"
                ipv6 = ", ".join(s.get("ipv6") or []) or "—"
                cname = " → ".join(s.get("cname") or []) or "—"
                cdn = s.get("cdn") or "Direct"
                rows.append([
                        Paragraph(_plain(s.get("subdomain", "")), S["code"]),
                    Paragraph(_plain(ipv4), S["body"]),
                    Paragraph(_plain(ipv6), S["body"]),
                    Paragraph(_plain(cname), S["code"]),
                    Paragraph(_plain(cdn), S["body"]),
                ])
            t = _make_table(rows, [45 * mm, 28 * mm, 28 * mm, 45 * mm, CONTENT_W - 146 * mm])
            story.append(KeepTogether(t))
        else:
            story.append(Paragraph("No subdomains discovered.", S["muted"]))
        story.append(Spacer(1, 4 * mm))

    # ── Ports ─────────────────────────────────────────────────────────────────
    ports_res = res.get("ports")
    if ports_res:
        story += _section("Port Scan Results", S)

        # Host & OS info
        host_i = ports_res.get("host_info", {})
        os_i   = ports_res.get("os_info", {})
        if host_i or os_i:
            meta_rows = []
            if host_i.get("hostname"): meta_rows.append(["Hostname", host_i["hostname"]])
            if host_i.get("mac"):      meta_rows.append(["MAC", host_i["mac"]])
            if host_i.get("vendor"):   meta_rows.append(["Vendor",   host_i["vendor"]])
            if os_i.get("name"):
                meta_rows.append([
                    "OS",
                    f"{os_i['name']} ({os_i.get('accuracy','')}% confidence)"
                    + (f" — {os_i['osfamily']}" if os_i.get("osfamily") else "")
                ])
            if meta_rows:
                mt = Table([[Paragraph(_plain(k), S["bold"]), Paragraph(_plain(v), S["body"])]
                            for k, v in meta_rows],
                           colWidths=[25*mm, CONTENT_W-25*mm])
                mt.setStyle(TableStyle([
                    ("FONTSIZE", (0,0), (-1,-1), 8),
                    ("TOPPADDING", (0,0), (-1,-1), 3),
                    ("BOTTOMPADDING", (0,0), (-1,-1), 3),
                    ("LEFTPADDING", (0,0), (-1,-1), 6),
                    ("BACKGROUND", (0,0), (-1,-1), BG_ROW),
                    ("BOX", (0,0), (-1,-1), 0.4, BORDER),
                    ("INNERGRID", (0,0), (-1,-1), 0.4, BORDER),
                ]))
                story.append(mt)
                story.append(Spacer(1, 2*mm))

        ports = ports_res.get("open_ports", [])
        if ports:
            service_counts = _count_by(ports, lambda p: p.get("service") or "unknown")
            proto_counts = _count_by(ports, lambda p: (p.get("proto") or p.get("protocol") or "tcp").upper())
            story += _chart_grid([
                _bar_chart("Top Services", sorted(service_counts.items(), key=lambda item: (-item[1], item[0]))),
                _bar_chart("Protocol Split", sorted(proto_counts.items(), key=lambda item: (-item[1], item[0]))),
            ])
            rows = [["Port", "Proto", "Service", "Product / Version", "Extra Info"]]
            for p in ports:
                ver = " ".join(filter(None, [p.get("product",""), p.get("version","")])) or "—"
                rows.append([
                    Paragraph(str(p["port"]), S["code"]),
                    Paragraph(_plain(p.get("proto","TCP")), S["body"]),
                    Paragraph(_plain(p.get("service","—") or "—"), S["body"]),
                    Paragraph(_plain(ver), S["body"]),
                    Paragraph(_plain(p.get("extrainfo","") or "—"), S["muted"]),
                ])
            t = _make_table(rows, [16*mm, 14*mm, 28*mm, 55*mm, CONTENT_W-113*mm])
            story.append(KeepTogether(t))

            # Script output (abbreviated)
            has_scripts = any(p.get("scripts") for p in ports)
            if has_scripts:
                story.append(Spacer(1, 2*mm))
                story.append(Paragraph("NSE Script Output", S["sub_head"]))
                for p in ports:
                    for sid, out in (p.get("scripts") or {}).items():
                        label = f"Port {p['port']} — {sid}"
                        story.append(Paragraph(_plain(label), S["bold"]))
                        story.append(Paragraph(_plain(out[:400].replace("\n", " ")), S["code"]))
        else:
            story.append(Paragraph("No open ports found.", S["muted"]))
        story.append(Spacer(1, 4*mm))

    # ── CVE ───────────────────────────────────────────────────────────────────
    cve_res = res.get("cve")
    if cve_res:
        sources_used = cve_res.get("sources_used", ["NVD"])
        story += _section(f"CVE Correlation  [{', '.join(sources_used)}]", S)
        correlations = [
            c for c in cve_res.get("correlations", [])
            if isinstance(c, dict) and c.get("cves")
        ]
        if correlations:
            cves_flat = [cve for entry in correlations for cve in entry.get("cves", [])]
            severity_counts = _count_by(cves_flat, lambda cve: _normalize_sev(cve.get("severity")))
            ordered_severity = ["Critical", "High", "Medium", "Low", "N/A"]
            severity_items = [(label, severity_counts.get(label, 0)) for label in ordered_severity if severity_counts.get(label, 0)]
            score_counts = _count_by(cves_flat, lambda cve: _score_bucket(cve.get("score")))
            score_order = ["0-3", "3-5", "5-7", "7-9", "9-10", "N/A"]
            score_items = [(label, score_counts.get(label, 0)) for label in score_order if score_counts.get(label, 0)]
            sev_fill_map = {
                "Critical": SEV_COLORS["Critical"][0],
                "High": SEV_COLORS["High"][0],
                "Medium": SEV_COLORS["Medium"][0],
                "Low": SEV_COLORS["Low"][0],
                "N/A": MUTED,
            }
            score_fill_map = {
                "0-3": MUTED,
                "3-5": SEV_COLORS["Low"][0],
                "5-7": SEV_COLORS["Medium"][0],
                "7-9": SEV_COLORS["High"][0],
                "9-10": SEV_COLORS["Critical"][0],
                "N/A": MUTED,
            }
            story += _chart_grid([
                _bar_chart("Severity Distribution", severity_items, color_map=sev_fill_map),
                _bar_chart("CVSS Score Buckets", score_items, color_map=score_fill_map),
            ])
            for entry in correlations:
                if entry.get("port") is not None:
                    label = f"Port {entry['port']} — {entry.get('service', '')} {entry.get('version', '')}"
                else:
                    label = f"{entry.get('source', 'OSINT')} — {entry.get('keyword', '')}"
                cves = entry["cves"]
                for idx, cve_chunk in enumerate(_chunked(cves, CVE_ROWS_PER_CHUNK)):
                    chunk_label = label.strip() if idx == 0 else f"{label.strip()} (continued)"
                    story.append(Paragraph(chunk_label, S["sub_head"]))

                    rows = [["CVE / ID", "Source", "Severity", "Score", "Description / Exploits"]]
                    for cve in cve_chunk:
                        cve_id = cve.get("cve_id") or cve.get("id") or "Unknown CVE"
                        ref_url = ((cve.get("references") or [None])[0]
                                   or f"https://nvd.nist.gov/vuln/detail/{cve_id}")
                        exploit_text = ""
                        if cve.get("exploits"):
                            exploit_text = "<br/>" + "<br/>".join(
                                f'<link href="{e}" color="#cf222e">💥 {e[:60]}</link>'
                                for e in cve["exploits"][:2]
                            )
                        rows.append([
                            Paragraph(f'<link href="{ref_url}" color="#1f6feb">{_plain(cve_id)}</link>', S["body"]),
                            Paragraph(_plain(cve.get("source", "NVD")), S["body"]),
                            Paragraph(_plain(_sev_text(cve.get("severity"))), S["bold"]),
                            Paragraph(_plain(cve.get("score", "N/A")), S["body"]),
                            Paragraph(_plain(cve.get("description", "")[:240]) + exploit_text, S["body"]),
                        ])

                    col_w = [27*mm, 18*mm, 18*mm, 13*mm, CONTENT_W - 76*mm]
                    t = _make_table(rows, col_w)
                    _apply_sev_colors(t, cve_chunk)
                    story.append(KeepTogether(t))
                    story.append(Spacer(1, 3 * mm))
        else:
            story.append(Paragraph("No CVEs correlated.", S["muted"]))
        story.append(Spacer(1, 4 * mm))

    # ── Web ───────────────────────────────────────────────────────────────────
    # Merge basic web + comprehensive web_vulnerabilities findings
    all_web_findings = reportable
    if all_web_findings or false_positives or res.get("web") or res.get("web_vulnerabilities"):
        story += _section("Web Vulnerability Findings", S)
        findings = all_web_findings
        if findings:
            type_counts = _count_by(findings, lambda f: f.get("type") or "Unknown")
            severity_counts = _count_by(findings, lambda f: _normalize_sev(f.get("severity")))
            ordered_severity = ["Critical", "High", "Medium", "Low", "N/A"]
            severity_items = [(label, severity_counts.get(label, 0)) for label in ordered_severity if severity_counts.get(label, 0)]
            sev_fill_map = {
                "Critical": SEV_COLORS["Critical"][0],
                "High": SEV_COLORS["High"][0],
                "Medium": SEV_COLORS["Medium"][0],
                "Low": SEV_COLORS["Low"][0],
                "N/A": MUTED,
            }
            story += _chart_grid([
                _bar_chart("Finding Types", sorted(type_counts.items(), key=lambda item: (-item[1], item[0]))),
                _bar_chart("Severity Distribution", severity_items, color_map=sev_fill_map),
            ])
            story.append(Spacer(1, 3 * mm))
            story.append(Paragraph("Detailed findings", S["sub_head"]))
            for entry in entries:
                story += _finding_card(entry, annotations, evidence_files, project["target"], S)

            # ─── Compliance & Standards Section ───
            story.append(Spacer(1, 4 * mm))
            story += _section("Compliance & Standards Mapping", S)

            # Collect OWASP categories
            owasp_counts = _count_by(findings, lambda f: f.get("owasp_category", "Unknown"))
            if owasp_counts:
                rows = [["OWASP Category", "Count"]]
                for owasp, count in sorted(owasp_counts.items(), key=lambda x: -x[1]):
                    rows.append([
                        Paragraph(_plain(owasp), S["body"]),
                        Paragraph(str(count), S["bold"]),
                    ])
                t = _make_table(rows, [CONTENT_W * 0.7, CONTENT_W * 0.3])
                story.append(Paragraph("OWASP Top 10 2021 Mapping:", S["sub_head"]))
                story.append(t)
                story.append(Spacer(1, 2 * mm))

            # Collect CWE IDs
            cwe_counts = _count_by(findings, lambda f: f.get("cwe_id", "Unknown"))
            if cwe_counts:
                rows = [["CWE ID", "Description", "Count"]]
                cwe_descriptions = {
                    "CWE-89": "SQL Injection",
                    "CWE-79": "Cross-site Scripting",
                    "CWE-352": "Cross-Site Request Forgery",
                    "CWE-918": "Server-Side Request Forgery",
                    "CWE-639": "Authorization Issues",
                    "CWE-434": "Unrestricted Upload of File",
                    "CWE-22": "Path Traversal",
                    "CWE-287": "Improper Authentication",
                    "CWE-327": "Use of Broken Cryptography",
                    "CWE-200": "Exposure of Sensitive Information",
                    "CWE-16": "Configuration",
                    "CWE-502": "Deserialization of Untrusted Data",
                    "CWE-840": "Business Logic",
                    "CWE-770": "Allocation of Resources",
                }
                for cwe, count in sorted(cwe_counts.items(), key=lambda x: -x[1])[:10]:
                    desc = cwe_descriptions.get(cwe, "")
                    rows.append([
                        Paragraph(_plain(cwe), S["code"]),
                        Paragraph(_plain(desc), S["body"]),
                        Paragraph(str(count), S["bold"]),
                    ])
                t = _make_table(rows, [18 * mm, CONTENT_W - 40 * mm, 22 * mm])
                story.append(Paragraph("CWE (Common Weakness Enumeration) References:", S["sub_head"]))
                story.append(t)
                story.append(Spacer(1, 2 * mm))

            # Collect compliance frameworks
            compliance_frameworks = set()
            for f in findings:
                if f.get("compliance_impact"):
                    if isinstance(f["compliance_impact"], list):
                        compliance_frameworks.update(f["compliance_impact"])
                    else:
                        compliance_frameworks.add(f["compliance_impact"])

            if compliance_frameworks:
                frameworks_text = ", ".join(sorted(compliance_frameworks))
                story.append(Paragraph("Affected Compliance Frameworks:", S["sub_head"]))
                story.append(Paragraph(_plain(frameworks_text), S["body"]))
                story.append(Spacer(1, 2 * mm))

            # CVSS Score Distribution
            cvss_scores = [f.get("cvss_score", 0) for f in findings if f.get("cvss_score")]
            if cvss_scores:
                avg_cvss = sum(cvss_scores) / len(cvss_scores)
                story.append(Paragraph("CVSS v3.1 Scoring:", S["sub_head"]))
                cvss_row = [[
                    f"Average CVSS Score: {avg_cvss:.1f}/10.0",
                    f"Highest: {max(cvss_scores):.1f}",
                    f"Lowest: {min(cvss_scores):.1f}",
                ]]
                t = Table(cvss_row, colWidths=[CONTENT_W / 3] * 3)
                t.setStyle(TableStyle([
                    ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("BACKGROUND", (0, 0), (-1, -1), BG_ROW),
                    ("BOX", (0, 0), (-1, -1), 0.4, BORDER),
                ]))
                story.append(t)
        else:
            story.append(Paragraph("No web vulnerabilities detected.", S["muted"]))
        story.append(Spacer(1, 4 * mm))

    # ── Build ─────────────────────────────────────────────────────────────────
    story += _roadmap_section(roadmap, S)
    if fp_unique:
        story += _false_positive_appendix(fp_unique, ids, annotations, S)

    doc.multiBuild(story, onFirstPage=lambda canvas, d: None, onLaterPages=_footer)
    return buf.getvalue()
