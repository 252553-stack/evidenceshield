"""توليد تقرير PDF عربي (RTL) برمز QR، بمكتبة ReportLab وخط DejaVu المدمج."""
import io
import textwrap

import arabic_reshaper
import qrcode
from bidi.algorithm import get_display
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
FONT_B = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
pdfmetrics.registerFont(TTFont("AR", FONT))
pdfmetrics.registerFont(TTFont("AR-B", FONT_B))


def A(text) -> str:
    return get_display(arabic_reshaper.reshape(str(text)))


def st(size=10, bold=False, align=2):
    return ParagraphStyle("s", fontName="AR-B" if bold else "AR", fontSize=size, leading=size + 6, alignment=align)


def para(text, size=10, bold=False, width=80):
    """الأسطر الطويلة تُقسَّم يدوياً لأن bidi يعمل على السطر الكامل."""
    out = []
    for line in str(text).splitlines() or [""]:
        for chunk in textwrap.wrap(line, width) or [""]:
            out.append(Paragraph(A(chunk), st(size, bold)))
    return out


def table(headers, rows, widths):
    data = [[Paragraph(A(h), st(8, True)) for h in reversed(headers)]]
    for r in rows:
        data.append([Paragraph(A(c), st(7.5)) for c in reversed(r)])
    t = Table(data, colWidths=list(reversed(widths)), repeatRows=1)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                           ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e9ebee")),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return t


def split_hash(h):
    return h[:32] + " " + h[32:] if h else ""


def build_report_pdf(ctx: dict) -> bytes:
    """ctx: report_no, unit, date, case, items, files, events, entities, links, findings, chain_head, verify_url"""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, rightMargin=1.8 * cm, leftMargin=1.8 * cm,
                            topMargin=1.5 * cm, bottomMargin=1.5 * cm, invariant=1,
                            title=ctx["report_no"], author="EvidenceShield")
    s = []
    # 1) الترويسة
    s += para(ctx["unit"], 14, True)
    s += para(f"تقرير فحص دليل رقمي - رقم التقرير: {ctx['report_no']}", 11, True)
    s += para(f"تاريخ الإصدار: {ctx['date']}", 9)
    s.append(Spacer(1, 8))
    # 2) بيانات القضية
    c = ctx["case"]
    s += para("1. بيانات القضية", 11, True)
    s += para(f"الرقم المرجعي: {c['reference_no']}  |  العنوان: {c['title']}  |  نوع الجريمة: {c['crime_type']}", 9)
    # 3) عناصر الدليل
    s += para("2. عناصر الدليل", 11, True)
    s.append(table(["رقم", "المصدر", "طريقة الحصول", "سلّمه", "وقت الاستلام"],
                   [[i["id"], i["source"], i["acquisition_method"], i["delivered_by"], i["received_at"]]
                    for i in ctx["items"]], [1.2 * cm, 4.5 * cm, 3.5 * cm, 3.5 * cm, 4 * cm]))
    # 4) البصمات
    s += para("3. بصمات الملفات (عند الاستلام)", 11, True)
    s.append(table(["الملف", "النوع", "SHA-256", "MD5"],
                   [[f["original_name"], f["real_type"], split_hash(f["sha256"]), f["md5"]] for f in ctx["files"]],
                   [3 * cm, 2.5 * cm, 7.3 * cm, 4.5 * cm]))
    # 5) سلسلة الحيازة
    s += para("4. سلسلة الحيازة والأحداث", 11, True)
    s.append(table(["#", "الحدث", "المنفذ", "من", "إلى", "السبب", "الوقت"],
                   [[e["seq"], e["event_type"], e["actor"], e["from"], e["to"], e["reason"], e["timestamp"]]
                    for e in ctx["events"]],
                   [1 * cm, 3 * cm, 2.3 * cm, 2.3 * cm, 2.3 * cm, 3 * cm, 3.1 * cm]))
    # 6) نتائج التحليل
    s += para("5. نتائج التحليل (الكيانات التي أكدها المحقق)", 11, True)
    s.append(table(["النوع", "القيمة", "القيمة الموحدة"],
                   [[e["entity_type"], e["value"], e["normalized_value"]] for e in ctx["entities"]]
                   or [["-", "لا توجد كيانات مؤكدة", "-"]], [3 * cm, 7 * cm, 7 * cm]))
    if ctx["links"]:
        s += para("الروابط المؤكدة بين القضايا (خيوط تحقيق):", 9, True)
        for l in ctx["links"]:
            s += para(f"- القضية {l['other']}: {l['detail']}", 8)
    s += para("6. ملاحظات الفاحص ونتائجه", 11, True)
    s += para(ctx["findings"], 9)
    # 7) تنبيه
    s.append(Spacer(1, 6))
    s += para("تنبيه: الروابط بين القضايا خيوط تحقيق وليست دليلاً، والنظام لا يحكم بصحة محتوى الدليل أو "
              "تزويره، وإنما يثبت أن الملف لم يتغير منذ وصوله إلى النظام وتوثّق من تعامل معه ومتى.", 8, True)
    # 8) التوقيع والبصمة و QR
    qr = qrcode.make(ctx["verify_url"])
    qb = io.BytesIO()
    qr.save(qb, format="PNG")
    qb.seek(0)
    foot = Table([[Image(qb, 2.6 * cm, 2.6 * cm),
                   [*para(f"رقم التقرير: {ctx['report_no']}", 8),
                    *para("بصمة آخر حدث في سلسلة الحيازة عند الإصدار:", 8), Paragraph(ctx["chain_head"][:64], st(6.5, align=0)),
                    *para("بصمة التقرير SHA-256 وتوقيعه Ed25519 تُسجَّلان في النظام وتُعرضان في صفحة التحقق العامة.", 8)]]],
                 colWidths=[3 * cm, 14 * cm])
    s.append(Spacer(1, 6))
    s.append(foot)
    doc.build(s)
    return buf.getvalue()
