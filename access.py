"""تقييد الوصول بالقضية (الرمز ◐ في مصفوفة الصلاحيات)."""


def can_view_case(db, user, case_id) -> bool:
    c = db.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if not c:
        return False
    role = user["role"]
    if role == "supervisor":
        return True
    if role == "investigator":
        return c["investigator_id"] == user["id"]
    if role in ("examiner", "custodian"):
        # يرى القضايا التي له حيازة أو استلام فيها
        return bool(db.execute("""SELECT 1 FROM evidence_items WHERE case_id=? AND
                (received_by=? OR current_custodian=?)""", (case_id, user["id"], user["id"])).fetchone())
    return False


def can_view_item(db, user, item):
    role = user["role"]
    if role == "supervisor":
        return True
    if role == "investigator":
        c = db.execute("SELECT investigator_id FROM cases WHERE id=?", (item["case_id"],)).fetchone()
        return c["investigator_id"] == user["id"]
    if role in ("examiner", "custodian"):
        if user["id"] in (item["received_by"], item["current_custodian"]):
            return True
        # المستلم المعلّق يحتاج رؤية العنصر ليؤكد استلامه
        return bool(db.execute("SELECT 1 FROM custody_events WHERE item_id=? AND event_type='transfer_initiated' AND to_user=?",
                               (item["id"], user["id"])).fetchone())
    return False        # المدقق لا يرى الأدلة
