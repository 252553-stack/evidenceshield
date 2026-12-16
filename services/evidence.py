"""تسجيل الأدلة: فحص النوع ← بصمتان ← تشفير ← حفظ ← حدث في السلسلة. ونقل الحيازة."""
import os
import uuid

from data.db import now
from processing import crypto, validator
from processing.phash import compute_phash
from services import custody

ACQUISITION = ["جهاز", "وسيط تخزين", "بريد إلكتروني", "رد منصة"]


def validate_form(f):
    src, am, by, dev = (f.get(k, "").strip() for k in ("source", "acquisition_method", "delivered_by", "device_description"))
    if not 3 <= len(src) <= 200:
        return "المصدر: 3 إلى 200 حرف"
    if am not in ACQUISITION:
        return "طريقة الحصول غير صالحة"
    if not 3 <= len(by) <= 100:
        return "سُلِّم بواسطة: 3 إلى 100 حرف"
    if len(dev) > 300:
        return "وصف الجهاز: حتى 300 حرف"
    return None


def register_item(db, key, storage_dir, user, case_id, form, filename, data):
    """يعيد (نجاح، رسالة، item_id)."""
    err = validate_form(form)
    if err:
        return False, err, None
    ok, real, msg = validator.check_file(data)
    if not ok:
        custody.append_event(db, "upload_rejected", actor_id=user["id"], case_id=case_id,
                             extra={"reason_code": msg, "detected": real, "name": validator.safe_name(filename)})
        return False, msg, None
    sha, md5 = crypto.sha256_hex(data), crypto.md5_hex(data)       # البصمة على الأصل قبل التشفير
    ciphertext, nonce = crypto.encrypt(data, key)
    os.makedirs(storage_dir, exist_ok=True)
    stored = uuid.uuid4().hex + ".bin"                              # اسم عشوائي (منع Path Traversal)
    with open(os.path.join(storage_dir, stored), "wb") as fh:
        fh.write(ciphertext)
    ph = compute_phash(data) if real.startswith("image/") else None
    try:
        cur = db.execute("""INSERT INTO evidence_items
            (case_id,source,acquisition_method,delivered_by,device_description,received_at,received_by,current_custodian)
            VALUES (?,?,?,?,?,?,?,?)""",
                         (case_id, form["source"].strip(), form["acquisition_method"], form["delivered_by"].strip(),
                          form.get("device_description", "").strip(), now(), user["id"], user["id"]))
        item_id = cur.lastrowid
        cur = db.execute("""INSERT INTO evidence_files
            (item_id,original_name,real_type,size,sha256,md5,encrypted_path,nonce,phash) VALUES (?,?,?,?,?,?,?,?,?)""",
                         (item_id, validator.safe_name(filename), real, len(data), sha, md5, stored, nonce, ph))
        custody.append_event(db, "item_registered", actor_id=user["id"], item_id=item_id, case_id=case_id,
                             to_user=user["id"], commit=False,
                             extra={"source": form["source"].strip(), "method": form["acquisition_method"]})
        custody.append_event(db, "file_uploaded", actor_id=user["id"], item_id=item_id, case_id=case_id, commit=False,
                             extra={"file_id": cur.lastrowid, "sha256": sha, "md5": md5, "type": real, "size": len(data)})
        db.commit()
    except Exception:
        db.rollback()
        os.remove(os.path.join(storage_dir, stored))
        raise
    return True, "تم تسجيل الدليل وحفظه مشفراً", item_id


def read_file(db, key, storage_dir, file_row):
    """يفك التشفير ويعيد التحقق من البصمة (FR-11). يعيد (بايتات، مطابق؟)."""
    with open(os.path.join(storage_dir, file_row["encrypted_path"]), "rb") as fh:
        ct = fh.read()
    data = crypto.decrypt(ct, file_row["nonce"], key)
    return data, crypto.sha256_hex(data) == file_row["sha256"]


def pending_transfer(db, item_id):
    """آخر طلب نقل لم يُؤكَّد بعد، أو None."""
    ev = db.execute("""SELECT * FROM custody_events WHERE item_id=? AND event_type IN
        ('transfer_initiated','transfer_confirmed') ORDER BY seq DESC LIMIT 1""", (item_id,)).fetchone()
    return ev if ev and ev["event_type"] == "transfer_initiated" else None


def initiate_transfer(db, user, item, to_user_id, reason):
    if item["current_custodian"] != user["id"]:
        return False, "لست الحائز الحالي"
    if pending_transfer(db, item["id"]):
        return False, "يوجد نقل معلّق"
    target = db.execute("SELECT * FROM users WHERE id=? AND active=1 AND role IN ('examiner','custodian')",
                        (to_user_id,)).fetchone()
    if not target or target["id"] == user["id"]:
        return False, "مستلم غير صالح"
    if not 3 <= len((reason or "").strip()) <= 200:
        return False, "سبب النقل: 3 إلى 200 حرف"
    custody.append_event(db, "transfer_initiated", actor_id=user["id"], item_id=item["id"], case_id=item["case_id"],
                         from_user=user["id"], to_user=target["id"], reason=reason.strip())
    return True, "تم طلب النقل بانتظار تأكيد المستلم"


def confirm_transfer(db, user, item):
    p = pending_transfer(db, item["id"])
    if not p or p["to_user"] != user["id"]:
        return False, "لا يوجد نقل معلّق لك"
    db.execute("UPDATE evidence_items SET current_custodian=? WHERE id=?", (user["id"], item["id"]))
    custody.append_event(db, "transfer_confirmed", actor_id=user["id"], item_id=item["id"], case_id=item["case_id"],
                         from_user=p["from_user"], to_user=user["id"], reason=p["reason"])
    return True, "تم تأكيد استلام الحيازة"
