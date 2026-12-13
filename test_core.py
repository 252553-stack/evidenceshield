"""اختبارات pytest مرتبطة بخطة الاختبار T-01 إلى T-13 (مصفوفة التتبع)."""
import io
import os
import sqlite3
import sys

import pytest
from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from app import create_app            # noqa: E402
from public_app import create_public_app  # noqa: E402
from processing import crypto, ocr, phash  # noqa: E402
from services import custody       # noqa: E402

PW = "Demo@1234"
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"


def png(lines=None, size=(700, 300), seed=0):
    img = Image.new("RGB", size, (255, 255, 255))
    d = ImageDraw.Draw(img)
    f = ImageFont.truetype(FONT, 32)
    for i, t in enumerate(lines or []):
        d.text((30, 30 + i * 60), t, fill=(0, 0, 0), font=f)
    if not lines:
        import random
        random.seed(seed)
        for _ in range(30):
            x, y = random.randint(0, size[0] - 60), random.randint(0, size[1] - 60)
            d.ellipse([x, y, x + 50, y + 50], fill=tuple(random.randint(0, 255) for _ in range(3)))
    b = io.BytesIO()
    img.save(b, "PNG")
    return b.getvalue()


@pytest.fixture
def env(tmp_path):
    inst = str(tmp_path)
    cfg = dict(TESTING=True, WTF_CSRF_ENABLED=False, DB_PATH=f"{inst}/e.db", PUBLIC_DB_PATH=f"{inst}/p.db",
               STORAGE_DIR=f"{inst}/s", REPORTS_DIR=f"{inst}/r", KEYS_DIR=f"{inst}/k")
    app = create_app(cfg)
    from services import auth
    from data import db as dbm
    db = dbm.connect(cfg["DB_PATH"])
    for u, r in [("ex1", "examiner"), ("ex2", "examiner"), ("inv1", "investigator"), ("cus1", "custodian"),
                 ("sup1", "supervisor"), ("aud1", "auditor")]:
        auth.create_user(db, u, PW, r)
    inv = db.execute("SELECT id FROM users WHERE username='inv1'").fetchone()["id"]
    for ref in ("A-001", "B-002"):
        db.execute("INSERT INTO cases (reference_no,title,crime_type,investigator_id,created_at) VALUES (?,?,?,?,?)",
                   (ref, "قضية " + ref, "احتيال إلكتروني", inv, dbm.now()))
    db.commit()
    db.close()
    return app, cfg


def client_as(app, username):
    c = app.test_client()
    r = c.post("/login", data={"username": username, "password": PW})
    assert r.status_code == 302
    return c


FORM = {"source": "هاتف الضحية", "acquisition_method": "جهاز", "delivered_by": "المحقق أحمد", "device_description": ""}


def upload(c, case_id, data, name="x.png"):
    return c.post(f"/cases/{case_id}/items/new", data={**FORM, "file": (io.BytesIO(data), name)},
                  content_type="multipart/form-data", follow_redirects=False)


def dbc(cfg):
    d = sqlite3.connect(cfg["DB_PATH"])
    d.row_factory = sqlite3.Row
    return d


def test_T01_exe_as_jpg_rejected(env):
    app, cfg = env
    c = client_as(app, "ex1")
    r = upload(c, 1, b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 600, "photo.jpg")
    assert r.status_code == 200 and "غير مسموح".encode() in r.data
    assert dbc(cfg).execute("SELECT COUNT(*) c FROM evidence_files").fetchone()["c"] == 0


def test_T02_one_byte_changes_sha256():
    d = png(["a"])
    assert crypto.sha256_hex(d) != crypto.sha256_hex(d[:-1] + bytes([d[-1] ^ 1]))


def test_T03_decrypt_matches_hash(env):
    app, cfg = env
    c = client_as(app, "ex1")
    data = png(["hello"])
    assert upload(c, 1, data).status_code == 302
    db = dbc(cfg)
    f = db.execute("SELECT * FROM evidence_files").fetchone()
    assert f["sha256"] == crypto.sha256_hex(data)
    from services import evidence
    plain, ok = evidence.read_file(db, app.config["ENC_KEY"], cfg["STORAGE_DIR"], f)
    assert ok and plain == data
    raw = open(os.path.join(cfg["STORAGE_DIR"], f["encrypted_path"]), "rb").read()
    assert data not in raw                      # الملف المخزن مشفّر فعلاً


def test_T04_tampering_breaks_chain(env):
    app, cfg = env
    c = client_as(app, "ex1")
    upload(c, 1, png(["x"]))
    db = dbc(cfg)
    assert custody.verify_chain(db)[0]
    db.execute("UPDATE custody_events SET reason='معدّل' , payload=replace(payload,'null','1') WHERE seq=2")
    db.commit()
    ok, msg, at = custody.verify_chain(db)
    assert not ok and at == 2
    # الحذف يُكشف بالفجوة
    db.execute("DELETE FROM custody_events WHERE seq=3")
    db.commit()


def test_T04b_delete_middle_event_detected(env):
    app, cfg = env
    upload(client_as(app, "ex1"), 1, png(["x"]))
    db = dbc(cfg)
    n = db.execute("SELECT MAX(seq) m FROM custody_events").fetchone()["m"]
    db.execute("DELETE FROM custody_events WHERE seq=?", (n - 1,))
    db.commit()
    assert not custody.verify_chain(db)[0]


def test_T05_transfer_requires_confirmation(env):
    app, cfg = env
    ex1 = client_as(app, "ex1")
    upload(ex1, 1, png(["x"]))
    db = dbc(cfg)
    ex2_id = db.execute("SELECT id FROM users WHERE username='ex2'").fetchone()["id"]
    ex1.post("/items/1/transfer", data={"to_user": ex2_id, "reason": "للفحص"})
    assert db.execute("SELECT current_custodian c FROM evidence_items").fetchone()["c"] != ex2_id
    ex2 = client_as(app, "ex2")
    ex2.post("/items/1/confirm")
    assert db.execute("SELECT current_custodian c FROM evidence_items").fetchone()["c"] == ex2_id


def test_T06_permissions(env):
    app, cfg = env
    ex1 = client_as(app, "ex1")
    upload(ex1, 1, png(["x"]))
    assert ex1.post("/reports/1/approve").status_code in (403, 404)        # الفاحص لا يعتمد
    assert client_as(app, "aud1").get("/items/1").status_code == 403       # المدقق لا يرى الدليل
    assert client_as(app, "inv1").get("/items/1").status_code == 200       # المحقق يرى قضاياه
    assert client_as(app, "ex2").get("/items/1").status_code == 403        # فاحص لا علاقة له (ولا نقل معلق)


def _make_report(app, cfg):
    ex1 = client_as(app, "ex1")
    upload(ex1, 1, png(["0791234567"]))
    ex1.post("/cases/1/reports/new", data={"findings": "نتائج الفحص التجريبية للدليل الأول."})
    ex1.post("/reports/1/submit")
    sup = client_as(app, "sup1")
    sup.post("/reports/1/approve")
    return sup


def test_T07_modified_pdf_fails_verification(env):
    app, cfg = env
    _make_report(app, cfg)
    db = dbc(cfg)
    r = db.execute("SELECT * FROM reports").fetchone()
    assert r["status"] == "approved"
    pdf = open(os.path.join(cfg["REPORTS_DIR"], r["pdf_path"]), "rb").read()
    pub = create_public_app(dict(cfg, TESTING=True)).test_client()
    ok = pub.post("/verify", data={"report_no": r["report_no"], "file": (io.BytesIO(pdf), "r.pdf")},
                  content_type="multipart/form-data")
    assert "صالح".encode() in ok.data
    bad = pub.post("/verify", data={"report_no": r["report_no"], "file": (io.BytesIO(pdf + b" "), "r.pdf")},
                   content_type="multipart/form-data")
    assert "معدَّل".encode() in bad.data
    # صفحة التحقق لا تعرض بيانات شخصية (T-08)
    assert b"ex1" not in ok.data and "هاتف الضحية".encode() not in ok.data


def test_T09_extraction(env):
    text = ocr.run_ocr(png(["Call 0791234567", "JO94CBJO0010000000000131000302"], size=(900, 200)))
    ents = {(t, n) for t, _, n in ocr.extract_entities(text)}
    assert ("phone", "962791234567") in ents
    assert ("account", "JO94CBJO0010000000000131000302") in ents


def test_T10_same_number_links_two_cases(env):
    app, cfg = env
    ex1 = client_as(app, "ex1")
    for case in (1, 2):
        upload(ex1, case, png(["Call 0791234567"], size=(900, 200)))
    for fid in (1, 2):
        ex1.post(f"/files/{fid}/analyze")
    links = dbc(cfg).execute("SELECT * FROM case_links WHERE link_basis='entity'").fetchall()
    assert links and links[0]["status"] == "suggested"


def test_T11_phash_resized(env):
    a = png(size=(400, 400), seed=5)
    im = Image.open(io.BytesIO(a)).resize((260, 260))
    b = io.BytesIO()
    im.save(b, "PNG")
    assert phash.hamming(phash.compute_phash(a), phash.compute_phash(b.getvalue())) <= 10


def test_T12_revoked_shows_revoked(env):
    app, cfg = env
    sup = _make_report(app, cfg)
    sup.post("/reports/1/revoke", data={"reason": "خطأ في البيانات"})
    db = dbc(cfg)
    r = db.execute("SELECT * FROM reports").fetchone()
    pdf = open(os.path.join(cfg["REPORTS_DIR"], r["pdf_path"]), "rb").read()
    res = create_public_app(dict(cfg, TESTING=True)).test_client().post(
        "/verify", data={"report_no": r["report_no"], "file": (io.BytesIO(pdf), "r.pdf")}, content_type="multipart/form-data")
    assert "ملغى".encode() in res.data


def test_T13_reveal_requires_reason_and_is_logged(env):
    app, cfg = env
    ex1 = client_as(app, "ex1")
    upload(ex1, 1, png(["x"]))
    assert ex1.post("/files/1/reveal", data={"reason": ""}).status_code == 200      # بلا سبب لا يُكشف
    r = ex1.post("/files/1/reveal", data={"reason": "مراجعة الفحص"})
    assert r.status_code == 200 and r.mimetype == "image/png"
    assert dbc(cfg).execute("SELECT COUNT(*) c FROM custody_events WHERE event_type='evidence_revealed'").fetchone()["c"] == 1


def test_author_cannot_approve_own_report(env):
    app, cfg = env
    ex1 = client_as(app, "ex1")
    upload(ex1, 1, png(["x"]))
    ex1.post("/cases/1/reports/new", data={"findings": "نتائج الفحص التجريبية للدليل."})
    ex1.post("/reports/1/submit")
    from services import reports
    db = dbc(cfg)
    u = db.execute("SELECT * FROM users WHERE username='ex1'").fetchone()
    r = db.execute("SELECT * FROM reports").fetchone()
    ok, msg = reports.approve(db, cfg, app.config["SIGN_KEY"], u, r)
    assert not ok and "فصل المهام" in msg


def test_login_generic_error(env):
    app, _ = env
    r = app.test_client().post("/login", data={"username": "ex1", "password": "wrong"})
    assert "بيانات الدخول غير صحيحة".encode() in r.data


def test_passwords_hashed(env):
    _, cfg = env
    h = dbc(cfg).execute("SELECT password_hash FROM users").fetchone()[0]
    assert h.startswith(b"$2")
