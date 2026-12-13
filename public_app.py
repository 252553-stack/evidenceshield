"""صفحة التحقق العامة: خدمة مستقلة تقرأ جدول بصمات التقارير فقط (لا وصول للأدلة)."""
import os
import sqlite3

from cryptography.hazmat.primitives import serialization
from flask import Flask, render_template_string, request

from config import Config
from processing import crypto

PAGE = """<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>التحقق من تقرير EvidenceShield</title><style>
body{margin:0;background:#eef1f5;font-family:Tahoma,Arial,sans-serif;color:#202124}
.wrap{max-width:520px;margin:40px auto;padding:0 14px}.card{background:#fff;border:1px solid #c9ced6;border-radius:8px;padding:24px}
h1{font-size:21px;text-align:center;margin:0 0 6px}p.sub{text-align:center;color:#5f6368;margin:0 0 18px;font-size:13px}
label{font-weight:bold;font-size:14px;display:block;margin:12px 0 4px}input{width:100%;padding:9px;border:1px solid #c9ced6;border-radius:4px;font:inherit;box-sizing:border-box}
button{width:100%;margin-top:16px;background:#2f6db5;color:#fff;border:0;border-radius:4px;padding:11px;font:inherit;font-weight:bold;cursor:pointer}
.res{margin-top:18px;border-radius:6px;padding:14px;border:1.5px solid}.valid{background:#e3f1e5;border-color:#5b9a63}.modified{background:#fde8e8;border-color:#c0504d}
.revoked{background:#fff1d6;border-color:#d9a21b}.unknown{background:#eee;border-color:#999}.res b{font-size:18px}.res div{margin-top:5px;font-size:14px}
.note{font-size:11.5px;color:#5f6368;text-align:center;margin-top:14px}</style></head><body><div class="wrap"><div class="card">
<h1>🛡 التحقق من تقرير EvidenceShield</h1><p class="sub">ارفع ملف PDF للتقرير لمطابقة بصمته وتوقيعه</p>
<form method="post" enctype="multipart/form-data"><label>رقم التقرير (من رمز QR أو الترويسة)</label>
<input name="report_no" value="{{ report_no }}" dir="ltr" placeholder="R-2026-0001"><label>ملف التقرير (PDF)</label><input type="file" name="file" accept=".pdf" required>
<button>تحقق</button></form>
{% if res %}<div class="res {{ res.cls }}"><b>{{ res.icon }} {{ res.title }}</b>{% if res.rec %}<div>رقم التقرير: <span dir="ltr">{{ res.rec.report_no }}</span></div>
<div>تاريخ الإصدار: {{ res.rec.issued_at }}</div><div>الجهة: {{ res.rec.unit }}</div>{% endif %}<div>{{ res.note }}</div></div>{% endif %}
<p class="note">لا تُعرض أي بيانات شخصية. التحقق بالبصمة للنسخة الرقمية فقط؛ النسخة المطبوعة تُطابَق بياناتها الظاهرة.</p></div></div></body></html>"""


def create_public_app(config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if config:
        app.config.update(config)
    with open(os.path.join(app.config["KEYS_DIR"], "sign_public.pem"), "rb") as f:
        pub = serialization.load_pem_public_key(f.read())

    def lookup(report_no=None, sha=None):
        db = sqlite3.connect(app.config["PUBLIC_DB_PATH"])
        db.row_factory = sqlite3.Row
        if report_no:
            r = db.execute("SELECT * FROM report_fingerprints WHERE report_no=?", (report_no,)).fetchone()
        else:
            r = db.execute("SELECT * FROM report_fingerprints WHERE pdf_sha256=?", (sha,)).fetchone()
        db.close()
        return r

    @app.route("/verify", methods=["GET", "POST"])
    @app.route("/", methods=["GET", "POST"])
    def verify():
        report_no = (request.values.get("report_no") or request.args.get("r") or "").strip()[:30]
        res = None
        if request.method == "POST" and request.files.get("file"):
            data = request.files["file"].read(20 * 1024 * 1024)
            sha = crypto.sha256_hex(data)
            rec = lookup(report_no or None, sha)
            if rec is None:
                res = dict(cls="unknown", icon="؟", title="غير مطابق", rec=None,
                           note="لا يوجد تقرير صادر عن النظام بهذه البصمة أو بهذا الرقم.")
            elif rec["pdf_sha256"] != sha or not crypto.verify_hex(pub, bytes.fromhex(sha), rec["signature"]):
                res = dict(cls="modified", icon="✘", title="معدَّل", rec=rec,
                           note="بصمة الملف لا تطابق المسجلة: الملف تغيّر بعد الإصدار.")
            elif rec["status"] == "revoked":
                res = dict(cls="revoked", icon="⚠", title="ملغى", rec=rec, note="هذا التقرير ملغى بقرار من المشرف.")
            else:
                res = dict(cls="valid", icon="✔", title="صالح", rec=rec,
                           note="البصمة والتوقيع مطابقان لما سُجّل عند الاعتماد.")
        return render_template_string(PAGE, res=res, report_no=report_no)

    return app


if __name__ == "__main__":
    create_public_app().run(port=5001, debug=False)
