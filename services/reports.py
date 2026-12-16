"""التقارير: مسودة ← تقديم ← اعتماد (توليد PDF وتوقيعه) أو رد ← إلغاء. والنسخة العامة للبصمة."""
import os
import sqlite3

from data.db import now
from processing import crypto
from processing.pdfgen import build_report_pdf
from services import custody


def create_draft(db, user, case_id, findings):
    findings = (findings or "").strip()
    if not 10 <= len(findings) <= 5000:
        return False, "النتائج: 10 إلى 5000 حرف", None
    ver = db.execute("SELECT COUNT(*) c FROM reports WHERE case_id=?", (case_id,)).fetchone()["c"] + 1
    cur = db.execute("INSERT INTO reports (case_id,version,author_id,findings,status,created_at) VALUES (?,?,?,?, 'draft', ?)",
                     (case_id, ver, user["id"], findings, now()))
    custody.append_event(db, "report_drafted", actor_id=user["id"], case_id=case_id, extra={"report_id": cur.lastrowid})
    return True, "تم حفظ المسودة", cur.lastrowid


def submit(db, user, report):
    if report["author_id"] != user["id"] or report["status"] != "draft":
        return False, "لا يمكن التقديم"
    db.execute("UPDATE reports SET status='submitted', review_note=NULL WHERE id=?", (report["id"],))
    custody.append_event(db, "report_submitted", actor_id=user["id"], case_id=report["case_id"],
                         extra={"report_id": report["id"]})
    return True, "تم تقديم التقرير للمشرف"


def return_report(db, user, report, note):
    if report["status"] != "submitted":
        return False, "التقرير ليس بحالة مقدَّم"
    if not 3 <= len((note or "").strip()) <= 500:
        return False, "اكتب ملاحظات الرد (3 إلى 500 حرف)"
    db.execute("UPDATE reports SET status='draft', review_note=? WHERE id=?", (note.strip(), report["id"]))
    custody.append_event(db, "report_returned", actor_id=user["id"], case_id=report["case_id"],
                         reason=note.strip(), extra={"report_id": report["id"]})
    return True, "تم رد التقرير للفاحص"


def _context(db, cfg, report, report_no, chain_head_hash):
    case = db.execute("SELECT * FROM cases WHERE id=?", (report["case_id"],)).fetchone()
    items = db.execute("SELECT * FROM evidence_items WHERE case_id=?", (case["id"],)).fetchall()
    ids = [i["id"] for i in items] or [-1]
    q = ",".join("?" * len(ids))
    files = db.execute(f"SELECT * FROM evidence_files WHERE item_id IN ({q})", ids).fetchall()
    names = {u["id"]: u["username"] for u in db.execute("SELECT id,username FROM users")}
    events = []
    for e in db.execute(f"SELECT * FROM custody_events WHERE item_id IN ({q}) ORDER BY seq", ids):
        events.append({"seq": e["seq"], "event_type": e["event_type"], "actor": names.get(e["actor_id"], "-"),
                       "from": names.get(e["from_user"], "-"), "to": names.get(e["to_user"], "-"),
                       "reason": e["reason"] or "-", "timestamp": e["timestamp"]})
    fids = [f["id"] for f in files] or [-1]
    fq = ",".join("?" * len(fids))
    entities = db.execute(f"SELECT * FROM extracted_entities WHERE file_id IN ({fq}) AND status='confirmed'", fids).fetchall()
    links = []
    for l in db.execute("SELECT * FROM case_links WHERE (case_a=? OR case_b=?) AND status='confirmed'",
                        (case["id"], case["id"])):
        other = l["case_b"] if l["case_a"] == case["id"] else l["case_a"]
        ref = db.execute("SELECT reference_no FROM cases WHERE id=?", (other,)).fetchone()["reference_no"]
        links.append({"other": ref, "detail": l["detail"]})
    return {"report_no": report_no, "unit": cfg["UNIT_NAME"], "date": now()[:10], "case": case,
            "items": items, "files": files, "events": events, "entities": entities, "links": links,
            "findings": report["findings"], "chain_head": chain_head_hash,
            "verify_url": f"{cfg['PUBLIC_URL']}/verify?r={report_no}"}


def approve(db, cfg, signing_key, user, report):
    """يولّد PDF ← SHA-256 ← توقيع Ed25519 ← حفظ ← نسخ البصمة إلى البيئة العامة."""
    if report["status"] != "submitted":
        return False, "التقرير ليس بحالة مقدَّم"
    if report["author_id"] == user["id"]:
        return False, "لا يجوز اعتماد تقرير كتبته بنفسك (فصل المهام)"
    report_no = f"R-{now()[:4]}-{report['id']:04d}"
    head = custody.chain_head(db)
    pdf = build_report_pdf(_context(db, cfg, report, report_no, head))
    digest_hex = crypto.sha256_hex(pdf)
    signature = crypto.sign_hex(signing_key, bytes.fromhex(digest_hex))
    os.makedirs(cfg["REPORTS_DIR"], exist_ok=True)
    path = f"{report_no}.pdf"
    with open(os.path.join(cfg["REPORTS_DIR"], path), "wb") as f:
        f.write(pdf)
    t = now()
    db.execute("""UPDATE reports SET status='approved', report_no=?, pdf_path=?, pdf_sha256=?, signature=?,
                  approved_by=?, approved_at=? WHERE id=?""",
               (report_no, path, digest_hex, signature, user["id"], t, report["id"]))
    custody.append_event(db, "report_approved", actor_id=user["id"], case_id=report["case_id"], commit=False,
                         extra={"report_id": report["id"], "report_no": report_no, "pdf_sha256": digest_hex})
    db.commit()
    _publish(cfg, report_no, digest_hex, signature, "valid", t)
    return True, f"تم اعتماد التقرير {report_no}"


def revoke(db, cfg, user, report, reason):
    if report["status"] != "approved":
        return False, "التقرير غير معتمد"
    if not 3 <= len((reason or "").strip()) <= 500:
        return False, "سبب الإلغاء إلزامي (3 إلى 500 حرف)"
    t = now()
    db.execute("UPDATE reports SET status='revoked', revoked_reason=?, revoked_at=?, revoked_by=? WHERE id=?",
               (reason.strip(), t, user["id"], report["id"]))
    custody.append_event(db, "report_revoked", actor_id=user["id"], case_id=report["case_id"],
                         reason=reason.strip(), extra={"report_id": report["id"], "report_no": report["report_no"]})
    pub = sqlite3.connect(cfg["PUBLIC_DB_PATH"])
    pub.execute("UPDATE report_fingerprints SET status='revoked' WHERE report_no=?", (report["report_no"],))
    pub.commit()
    pub.close()
    return True, "تم إلغاء التقرير (لا يُحذف)"


def _publish(cfg, report_no, sha, sig, status, issued):
    """نسخ بصمة التقرير المعتمد فقط إلى قاعدة البيئة العامة."""
    pub = sqlite3.connect(cfg["PUBLIC_DB_PATH"])
    pub.execute("INSERT OR REPLACE INTO report_fingerprints VALUES (?,?,?,?,?,?)",
                (report_no, sha, sig, status, issued[:10], cfg["UNIT_NAME"]))
    pub.commit()
    pub.close()
