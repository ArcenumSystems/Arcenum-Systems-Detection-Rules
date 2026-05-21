"""
Arcenum Validation Engine (AVE)
Stage 5: Premium Executive Report Generator
Mandiant / CrowdStrike / Palo Alto level design
Author: Pradhyumna Ghogare / Arcenum Systems
"""

import json
from pathlib import Path
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether
)
from reportlab.graphics.shapes import Drawing, Rect, String, Line, Circle
from reportlab.graphics.charts.piecharts import Pie

C_NEAR_BLACK = colors.HexColor("#0a0a0f")
C_DARK_NAVY  = colors.HexColor("#080d1a")
C_NAVY       = colors.HexColor("#0d1b2a")
C_CARD       = colors.HexColor("#111827")
C_BORDER     = colors.HexColor("#1e2a3a")
C_RED        = colors.HexColor("#ff2d2d")
C_BLUE_LIGHT = colors.HexColor("#3b82f6")
C_PASS       = colors.HexColor("#00d4aa")
C_FAIL       = colors.HexColor("#ff2d2d")
C_GAP        = colors.HexColor("#f59e0b")
C_SKIP       = colors.HexColor("#4b5563")
C_WHITE      = colors.HexColor("#ffffff")
C_GRAY_400   = colors.HexColor("#9ca3af")
C_GRAY_600   = colors.HexColor("#4b5563")
C_TEXT       = colors.HexColor("#e2e8f0")
C_TEXT_DIM   = colors.HexColor("#94a3b8")
W, H = letter


def S(name, **kw):
    d = dict(fontName="Helvetica", fontSize=10, leading=14, textColor=C_TEXT, spaceAfter=4)
    d.update(kw)
    return ParagraphStyle(name, **d)


def build_styles():
    return {
        "cover_eyebrow": S("cover_eyebrow", fontSize=8, textColor=C_RED,
                           fontName="Helvetica-Bold", alignment=TA_LEFT),
        "cover_h1":  S("cover_h1", fontSize=34, leading=42, textColor=C_WHITE,
                       fontName="Helvetica-Bold", spaceAfter=10),
        "cover_h2":  S("cover_h2", fontSize=14, leading=20, textColor=C_TEXT_DIM,
                       fontName="Helvetica", spaceAfter=6),
        "section_label": S("section_label", fontSize=8, textColor=C_RED,
                           fontName="Helvetica-Bold", spaceBefore=18, spaceAfter=4),
        "section_h2": S("section_h2", fontSize=16, leading=22, textColor=C_WHITE,
                        fontName="Helvetica-Bold", spaceAfter=8),
        "body":      S("body", fontSize=10, leading=16, textColor=C_TEXT_DIM,
                       fontName="Helvetica", spaceAfter=8, alignment=TA_JUSTIFY),
        "body_white":S("body_white", fontSize=10, leading=16, textColor=C_WHITE,
                       fontName="Helvetica", spaceAfter=4),
        "bold":      S("bold", fontSize=10, textColor=C_WHITE,
                       fontName="Helvetica-Bold", spaceAfter=4),
        "small":     S("small", fontSize=8, leading=12, textColor=C_GRAY_400,
                       fontName="Helvetica"),
        "table_h":   S("table_h", fontSize=8, textColor=C_WHITE,
                       fontName="Helvetica-Bold", alignment=TA_CENTER),
        "table_c":   S("table_c", fontSize=9, textColor=C_TEXT_DIM,
                       fontName="Helvetica", leading=13),
        "table_c_center": S("table_c_center", fontSize=9, textColor=C_TEXT_DIM,
                            fontName="Helvetica", alignment=TA_CENTER),
        "kpi_num":   S("kpi_num", fontSize=30, leading=34, textColor=C_WHITE,
                       fontName="Helvetica-Bold", alignment=TA_CENTER),
        "kpi_lbl":   S("kpi_lbl", fontSize=7, textColor=C_GRAY_400,
                       fontName="Helvetica-Bold", alignment=TA_CENTER),
        "callout":   S("callout", fontSize=10, leading=15, textColor=C_TEXT_DIM,
                       fontName="Helvetica", leftIndent=14),
        "risk_high": S("risk_high", fontSize=11, textColor=C_FAIL, fontName="Helvetica-Bold"),
        "risk_med":  S("risk_med",  fontSize=11, textColor=C_GAP,  fontName="Helvetica-Bold"),
        "risk_low":  S("risk_low",  fontSize=11, textColor=C_PASS, fontName="Helvetica-Bold"),
    }


def page_canvas(c, doc):
    c.saveState()
    c.setFillColor(C_NEAR_BLACK)
    c.rect(0, 0, W, H, fill=1, stroke=0)
    c.setStrokeColor(colors.HexColor("#0d1520"))
    c.setLineWidth(0.3)
    for y in range(0, int(H), 18):
        c.line(0, y, W, y)
    c.setFillColor(C_DARK_NAVY)
    c.rect(0, H - 42, W, 42, fill=1, stroke=0)
    c.setFillColor(C_RED)
    c.rect(0, H - 42, 3, 42, fill=1, stroke=0)
    c.setFont("Helvetica-Bold", 9)
    c.setFillColor(C_WHITE)
    c.drawString(18, H - 26, "ARCENUM SYSTEMS")
    c.setFont("Helvetica", 8)
    c.setFillColor(C_GRAY_400)
    c.drawString(142, H - 26, "//  DETECTION VALIDATION ENGINE  v1.0")
    c.setFont("Helvetica", 8)
    c.setFillColor(C_RED)
    c.drawRightString(W - 18, H - 26, "CONFIDENTIAL")
    c.setFillColor(C_DARK_NAVY)
    c.rect(0, 0, W, 30, fill=1, stroke=0)
    c.setFillColor(C_RED)
    c.rect(0, 0, 3, 30, fill=1, stroke=0)
    c.setFont("Helvetica", 7.5)
    c.setFillColor(C_GRAY_600)
    c.drawString(18, 10, "Arcenum Systems  |  Pradhyumna Ghogare  |  github.com/ArcenumSystems")
    c.drawRightString(W - 18, 10, f"PAGE  {doc.page}")
    c.restoreState()


def cover_canvas(c, doc):
    c.saveState()
    c.setFillColor(C_DARK_NAVY)
    c.rect(0, 0, W, H, fill=1, stroke=0)
    c.setFillColor(C_RED)
    c.rect(0, 0, 5, H, fill=1, stroke=0)
    c.setFillColor(colors.HexColor("#0d1520"))
    path = c.beginPath()
    path.moveTo(W - 200, H)
    path.lineTo(W, H)
    path.lineTo(W, H - 300)
    path.close()
    c.drawPath(path, fill=1, stroke=0)
    c.setFillColor(C_RED)
    path2 = c.beginPath()
    path2.moveTo(W - 55, H)
    path2.lineTo(W, H)
    path2.lineTo(W, H - 55)
    path2.close()
    c.drawPath(path2, fill=1, stroke=0)
    c.setStrokeColor(colors.HexColor("#0d1828"))
    c.setLineWidth(0.4)
    for y in range(0, int(H), 20):
        c.line(0, y, W, y)
    c.setFillColor(colors.HexColor("#060b14"))
    c.rect(0, 0, W, 140, fill=1, stroke=0)
    c.setFillColor(C_RED)
    c.rect(18, 140, W - 36, 1.5, fill=1, stroke=0)
    c.setFont("Helvetica-Bold", 10)
    c.setFillColor(C_WHITE)
    c.drawString(18, H - 36, "ARCENUM SYSTEMS")
    c.setFont("Helvetica", 8)
    c.setFillColor(C_RED)
    c.drawString(150, H - 36, "//  DETECTION ENGINEERING")
    c.setFont("Helvetica", 8)
    c.setFillColor(C_GRAY_400)
    c.drawString(18, 12, "github.com/ArcenumSystems  |  github.com/PradhyumnaGhogare  |  PROPRIETARY & CONFIDENTIAL")
    c.restoreState()


def coverage_bar(pct, width=430, height=26):
    d = Drawing(width, height)
    d.add(Rect(0, 0, width, height, rx=3, ry=3,
               fillColor=C_BORDER, strokeColor=None))
    fill_w = max(6, width * pct / 100)
    fc = C_PASS if pct >= 80 else (C_GAP if pct >= 50 else C_FAIL)
    d.add(Rect(0, 0, fill_w, height, rx=3, ry=3,
               fillColor=fc, strokeColor=None))
    d.add(String(width / 2, 8, f"{pct:.1f}%",
                 fontSize=10, fillColor=C_WHITE,
                 fontName="Helvetica-Bold", textAnchor="middle"))
    return d


def donut_chart(passed, failed, gap, skip):
    d = Drawing(170, 170)
    total = max(passed + failed + gap + skip, 1)
    pie = Pie()
    pie.x = 15
    pie.y = 15
    pie.width = 140
    pie.height = 140
    pie.data = [max(passed,0.01), max(failed,0.01), max(gap,0.01), max(skip,0.01)]
    pie.slices[0].fillColor = C_PASS
    pie.slices[1].fillColor = C_FAIL
    pie.slices[2].fillColor = C_GAP
    pie.slices[3].fillColor = C_SKIP
    pie.slices.strokeColor  = C_NEAR_BLACK
    pie.slices.strokeWidth  = 2
    pie.sideLabels = 0
    d.add(pie)
    pct = round(passed / total * 100)
    d.add(String(85, 85, f"{pct}%",
                 fontSize=20, fillColor=C_WHITE,
                 fontName="Helvetica-Bold", textAnchor="middle"))
    d.add(String(85, 68, "PASS RATE",
                 fontSize=7, fillColor=C_GRAY_400,
                 fontName="Helvetica-Bold", textAnchor="middle"))
    return d


def kpi_row(summary, styles):
    pct = summary.get("coverage_pct", 0)
    data = [[
        Paragraph(f"{pct:.0f}%",                  styles["kpi_num"]),
        Paragraph(str(summary.get("passed",0)),    styles["kpi_num"]),
        Paragraph(str(summary.get("failed",0)),    styles["kpi_num"]),
        Paragraph(str(summary.get("gaps",0)),      styles["kpi_num"]),
    ],[
        Paragraph("COVERAGE",  styles["kpi_lbl"]),
        Paragraph("CONFIRMED", styles["kpi_lbl"]),
        Paragraph("FAILED",    styles["kpi_lbl"]),
        Paragraph("GAPS",      styles["kpi_lbl"]),
    ]]
    bgs = [colors.HexColor("#0d1b2a"), colors.HexColor("#052016"),
           colors.HexColor("#1a0808"), colors.HexColor("#1a1000")]
    tops = [C_BLUE_LIGHT, C_PASS, C_FAIL, C_GAP]
    t = Table(data, colWidths=[1.55*inch]*4, rowHeights=[0.65*inch, 0.28*inch])
    ts = TableStyle([("ALIGN",(0,0),(-1,-1),"CENTER"),("VALIGN",(0,0),(-1,-1),"MIDDLE"),
                     ("TOPPADDING",(0,0),(-1,-1),8),("BOTTOMPADDING",(0,0),(-1,-1),6)])
    for i in range(4):
        ts.add("BACKGROUND",(i,0),(i,-1),bgs[i])
        ts.add("LINEABOVE",(i,0),(i,-1),2,tops[i])
        ts.add("BOX",(i,0),(i,-1),0.3,C_BORDER)
    t.setStyle(ts)
    return t


def results_table(results, styles):
    STATUS_COLOR = {"PASS":C_PASS,"FAIL":C_FAIL,"GAP":C_GAP,"SKIP":C_SKIP}
    STATUS_BG    = {"PASS":colors.HexColor("#031a13"),"FAIL":colors.HexColor("#1a0505"),
                    "GAP":colors.HexColor("#1a1000"),"SKIP":colors.HexColor("#0d1117")}
    header = [
        Paragraph("RULE ID",    styles["table_h"]),
        Paragraph("TECHNIQUE",  styles["table_h"]),
        Paragraph("RULE NAME",  styles["table_h"]),
        Paragraph("STATUS",     styles["table_h"]),
        Paragraph("EVENTS",     styles["table_h"]),
    ]
    rows = [header]
    for r in results:
        status = r.get("status","SKIP")
        sc = STATUS_COLOR.get(status, C_SKIP)
        hx = f"#{sc.hexval()[2:]}"
        rows.append([
            Paragraph(r.get("rule_id",""),      styles["table_c"]),
            Paragraph(r.get("technique_id",""), styles["table_c"]),
            Paragraph(r.get("name",r.get("rule_id","")), styles["table_c"]),
            Paragraph(f'<font color="{hx}"><b>{status}</b></font>',
                      styles["table_c_center"]),
            Paragraph(str(r.get("alert_count",0)), styles["table_c_center"]),
        ])
    col_w = [0.9*inch, 1.0*inch, 2.65*inch, 0.75*inch, 0.7*inch]
    t = Table(rows, colWidths=col_w, repeatRows=1)
    tstyle = [
        ("BACKGROUND",(0,0),(-1,0),C_CARD),
        ("LINEBELOW",(0,0),(-1,0),1.5,C_RED),
        ("GRID",(0,0),(-1,-1),0.3,C_BORDER),
        ("ALIGN",(3,0),(4,-1),"CENTER"),
        ("VALIGN",(0,0),(-1,-1),"MIDDLE"),
        ("TOPPADDING",(0,0),(-1,-1),6),("BOTTOMPADDING",(0,0),(-1,-1),6),
        ("LEFTPADDING",(0,0),(-1,-1),7),("RIGHTPADDING",(0,0),(-1,-1),7),
    ]
    for i, r in enumerate(results, 1):
        tstyle.append(("BACKGROUND",(0,i),(-1,i),
                       STATUS_BG.get(r.get("status","SKIP"),colors.HexColor("#0d1117"))))
    t.setStyle(TableStyle(tstyle))
    return t


def section_header(label, title, styles):
    return [
        Paragraph(label, styles["section_label"]),
        Paragraph(title, styles["section_h2"]),
        HRFlowable(width="100%", thickness=0.5, color=C_BORDER, spaceAfter=10),
    ]


def build_cover(report, styles):
    story = []
    eng  = report.get("engagement","Client")
    plat = report.get("platform","SIEM").upper()
    ts   = report.get("timestamp", datetime.now().isoformat())[:10]
    summ = report.get("summary",{})
    pct  = summ.get("coverage_pct",0)

    story.append(Spacer(1, 1.1*inch))
    story.append(Paragraph("CONFIDENTIAL SECURITY ASSESSMENT", styles["cover_eyebrow"]))
    story.append(Spacer(1, 10))
    story.append(Paragraph("Detection<br/>Validation<br/>Report", styles["cover_h1"]))
    story.append(Spacer(1, 14))
    story.append(Paragraph(
        f"MITRE ATT&amp;CK Validation  ·  {plat} Platform  ·  Arcenum Validation Engine",
        styles["cover_h2"]
    ))
    story.append(Spacer(1, 26))

    meta = [[
        Paragraph("CLIENT", styles["kpi_lbl"]),
        Paragraph("PLATFORM", styles["kpi_lbl"]),
        Paragraph("DATE", styles["kpi_lbl"]),
        Paragraph("FRAMEWORK", styles["kpi_lbl"]),
    ],[
        Paragraph(eng,         styles["bold"]),
        Paragraph(plat,        styles["bold"]),
        Paragraph(ts,          styles["bold"]),
        Paragraph("MITRE ATT&amp;CK v14", styles["bold"]),
    ]]
    mt = Table(meta, colWidths=[1.6*inch]*4)
    mt.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(-1,-1),colors.HexColor("#060d1a")),
        ("LINEABOVE",(0,0),(-1,0),1,C_RED),
        ("BOX",(0,0),(-1,-1),0.3,C_BORDER),
        ("INNERGRID",(0,0),(-1,-1),0.3,C_BORDER),
        ("ALIGN",(0,0),(-1,-1),"LEFT"),
        ("VALIGN",(0,0),(-1,-1),"MIDDLE"),
        ("TOPPADDING",(0,0),(-1,-1),8),("BOTTOMPADDING",(0,0),(-1,-1),8),
        ("LEFTPADDING",(0,0),(-1,-1),10),
    ]))
    story.append(mt)
    story.append(Spacer(1, 26))
    story.append(Paragraph("OVERALL DETECTION COVERAGE", styles["cover_eyebrow"]))
    story.append(Spacer(1, 8))
    story.append(coverage_bar(pct, width=468))
    story.append(Spacer(1, 26))
    story.append(kpi_row(summ, styles))
    story.append(Spacer(1, 30))
    rl = "HIGH RISK" if pct < 50 else ("MEDIUM RISK" if pct < 80 else "LOW RISK")
    rs = "risk_high" if pct < 50 else ("risk_med"  if pct < 80 else "risk_low")
    story.append(Paragraph(f"RISK RATING:  {rl}", styles[rs]))
    story.append(PageBreak())
    return story


class ArcenumReportGenerator:
    def __init__(self, output_dir="reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, validation_report, output_filename=None):
        styles = build_styles()
        eng    = validation_report.get("engagement","client")
        plat   = validation_report.get("platform","siem")
        ts     = datetime.now().strftime("%Y%m%d_%H%M%S")
        fname  = output_filename or f"{eng.replace(' ','_').lower()}_{plat}_report_{ts}.pdf"
        out    = self.output_dir / fname

        doc = SimpleDocTemplate(
            str(out), pagesize=letter,
            leftMargin=0.75*inch, rightMargin=0.65*inch,
            topMargin=0.85*inch,  bottomMargin=0.65*inch,
            title=f"Arcenum Detection Report — {eng}",
            author="Arcenum Systems / Pradhyumna Ghogare"
        )

        story = []
        summ    = validation_report.get("summary",{})
        results = validation_report.get("results",[])

        # Cover
        story.extend(build_cover(validation_report, styles))

        # Executive Summary
        story.extend(section_header("01 // EXECUTIVE SUMMARY","Assessment Overview",styles))
        cov  = summ.get("coverage_pct",0)
        total = summ.get("total",0)
        rc = "#ff2d2d" if cov < 50 else ("#f59e0b" if cov < 80 else "#00d4aa")
        rw = "HIGH" if cov < 50 else ("MEDIUM" if cov < 80 else "LOW")
        story.append(Paragraph(
            f"Arcenum Systems conducted automated adversary emulation and detection "
            f"validation for <b>{eng}</b> on the <b>{plat.upper()}</b> platform using the "
            f"Arcenum Validation Engine. A total of <b>{total} detection rules</b> mapped "
            f"to MITRE ATT&amp;CK v14 were deployed and validated against live telemetry.",
            styles["body"]
        ))
        story.append(Paragraph(
            f'Coverage measured at <font color="{rc}"><b>{cov:.1f}%</b></font> — '
            f'<font color="{rc}"><b>{rw} RISK</b></font> posture. '
            f'<b>{summ.get("passed",0)}</b> rules confirmed, '
            f'<b>{summ.get("failed",0)}</b> require remediation, '
            f'<b>{summ.get("gaps",0)}</b> gaps identified.',
            styles["body"]
        ))
        story.append(Spacer(1, 10))

        # Donut + legend
        leg = Table([
            [donut_chart(summ.get("passed",0), summ.get("failed",0),
                         summ.get("gaps",0),   summ.get("skipped",0)),
             Table([
                 [Paragraph('<font color="#00d4aa">■</font>  PASS', styles["body_white"]),
                  Paragraph(str(summ.get("passed",0)), styles["bold"])],
                 [Paragraph('<font color="#ff2d2d">■</font>  FAIL', styles["body_white"]),
                  Paragraph(str(summ.get("failed",0)), styles["bold"])],
                 [Paragraph('<font color="#f59e0b">■</font>  GAP',  styles["body_white"]),
                  Paragraph(str(summ.get("gaps",0)),   styles["bold"])],
                 [Paragraph('<font color="#4b5563">■</font>  SKIP', styles["body_white"]),
                  Paragraph(str(summ.get("skipped",0)),styles["bold"])],
             ], colWidths=[1.1*inch, 0.5*inch])
            ]
        ], colWidths=[2.4*inch, 4.1*inch])
        leg.setStyle(TableStyle([("VALIGN",(0,0),(-1,-1),"MIDDLE"),
                                 ("LEFTPADDING",(0,0),(-1,-1),0),
                                 ("RIGHTPADDING",(0,0),(-1,-1),0)]))
        story.append(leg)
        story.append(Spacer(1, 14))
        story.append(Paragraph("DETECTION COVERAGE", styles["cover_eyebrow"]))
        story.append(Spacer(1, 6))
        story.append(coverage_bar(cov, width=455))
        story.append(PageBreak())

        # Detailed Results
        story.extend(section_header("02 // RULE VALIDATION","Detailed Detection Results",styles))
        story.append(results_table(results, styles))
        story.append(PageBreak())

        # Gap Analysis
        story.extend(section_header("03 // GAP ANALYSIS","Findings & Recommendations",styles))
        failed = [r for r in results if r.get("status")=="FAIL"]
        gaps   = [r for r in results if r.get("status")=="GAP"]

        if not failed and not gaps:
            story.append(Paragraph(
                "All deployed rules validated successfully. No gaps identified.",
                styles["body"]))
        else:
            if failed:
                story.append(Paragraph("RULES REQUIRING IMMEDIATE ATTENTION",
                                       styles["cover_eyebrow"]))
                story.append(Spacer(1,6))
                for r in failed:
                    rd = [[
                        Paragraph(
                            f'<font color="#ff2d2d"><b>{r.get("rule_id")}</b></font>  '
                            f'{r.get("name","")}', styles["body_white"])
                    ],[
                        Paragraph(
                            f'Technique: {r.get("technique_id","—")}  |  '
                            f'{r.get("reason","No alert generated")}  |  '
                            f'Action: Review log source and rule logic.',
                            styles["callout"])
                    ]]
                    rt = Table(rd, colWidths=[6.3*inch])
                    rt.setStyle(TableStyle([
                        ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#1a0505")),
                        ("BACKGROUND",(0,1),(-1,1),colors.HexColor("#0d0303")),
                        ("BOX",(0,0),(-1,-1),0.5,C_FAIL),
                        ("TOPPADDING",(0,0),(-1,-1),8),("BOTTOMPADDING",(0,0),(-1,-1),8),
                        ("LEFTPADDING",(0,0),(-1,-1),12),
                    ]))
                    story.append(rt)
                    story.append(Spacer(1,6))

            if gaps:
                story.append(Paragraph("COVERAGE GAPS — MISSING RULES",
                                       styles["cover_eyebrow"]))
                story.append(Spacer(1,6))
                for r in gaps:
                    story.append(Paragraph(
                        f'<font color="#f59e0b"><b>{r.get("rule_id")}</b></font> '
                        f'({r.get("technique_id","—")}) — No rule deployed. '
                        f'Custom detection development recommended.',
                        styles["callout"]))

        story.append(PageBreak())

        # Methodology
        story.extend(section_header("04 // METHODOLOGY","Validation Pipeline",styles))
        steps = [
            ("01","TTP MAPPING","Relevant MITRE ATT&CK techniques identified for client environment based on threat actor profiles."),
            ("02","RULE DEPLOYMENT","Matching Arcenum detection rules automatically deployed to target SIEM platform."),
            ("03","ADVERSARY EMULATION","ATT&CK techniques safely simulated to generate realistic telemetry without causing harm."),
            ("04","LIVE VALIDATION","SIEM APIs queried to confirm whether each rule generated an alert within the lookback window."),
            ("05","GAP REPORTING","Comprehensive pass/fail/gap analysis with actionable recommendations delivered as executive report."),
        ]
        for num, title, desc in steps:
            sd = [[
                Paragraph(f'<font color="#ff2d2d"><b>{num}</b></font>',
                          styles["section_h2"]),
                Table([[Paragraph(title, styles["cover_eyebrow"])],
                       [Paragraph(desc,  styles["body"])]],
                      colWidths=[5.5*inch])
            ]]
            st = Table(sd, colWidths=[0.6*inch, 5.5*inch])
            st.setStyle(TableStyle([
                ("BACKGROUND",(0,0),(-1,-1),colors.HexColor("#0d1117")),
                ("BOX",(0,0),(-1,-1),0.3,C_BORDER),
                ("VALIGN",(0,0),(-1,-1),"MIDDLE"),
                ("TOPPADDING",(0,0),(-1,-1),10),("BOTTOMPADDING",(0,0),(-1,-1),10),
                ("LEFTPADDING",(0,0),(-1,-1),12),
            ]))
            story.append(st)
            story.append(Spacer(1,6))

        story.append(Spacer(1,20))
        story.append(HRFlowable(width="100%", thickness=0.5, color=C_BORDER))
        story.append(Spacer(1,8))
        story.append(Paragraph(
            "All detection logic, validation methodology, and findings are proprietary to "
            "Arcenum Systems. Unauthorized redistribution prohibited. "
            "Contact: github.com/ArcenumSystems",
            styles["small"]
        ))

        doc.build(story, onFirstPage=cover_canvas, onLaterPages=page_canvas)
        print(f"\n[AVE] Premium report generated: {out}")
        return str(out)


if __name__ == "__main__":
    sample = {
        "engagement": "Acme FinTech",
        "platform": "splunk",
        "timestamp": datetime.now().isoformat(),
        "summary": {"total":6,"passed":4,"failed":2,"gaps":1,"skipped":0,"coverage_pct":66.7},
        "results": [
            {"rule_id":"ARC-001","technique_id":"T1003.001","name":"LSASS Memory Access",
             "status":"PASS","alert_count":2,"reason":"2 events detected"},
            {"rule_id":"ARC-002","technique_id":"T1003.006","name":"DCSync Attack",
             "status":"PASS","alert_count":4,"reason":"4 events detected"},
            {"rule_id":"ARC-003","technique_id":"T1562.001","name":"AMSI Bypass",
             "status":"FAIL","alert_count":0,"reason":"No alert — check PowerShell logging"},
            {"rule_id":"ARC-004","technique_id":"T1059.001","name":"PowerShell Execution",
             "status":"PASS","alert_count":3,"reason":"3 events detected"},
            {"rule_id":"ARC-005","technique_id":"T1047","name":"WMI Persistence",
             "status":"FAIL","alert_count":0,"reason":"WMI logs not ingested"},
            {"rule_id":"ARC-006","technique_id":"T1057","name":"Process Discovery",
             "status":"PASS","alert_count":1,"reason":"1 event detected"},
        ],
        "failed_rules":["ARC-003","ARC-005"], "gap_rules":[]
    }
    gen = ArcenumReportGenerator(output_dir="reports")
    gen.generate(sample)
