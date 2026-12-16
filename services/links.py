"""ربط القضايا: تطابق الكيانات الموحدة، وتشابه pHash. كل رابط يبدأ 'suggested' بانتظار المحقق."""
from processing.phash import hamming


def _add_link(db, case_x, case_y, basis, entity_id, detail):
    a, b = sorted((case_x, case_y))
    if db.execute("SELECT 1 FROM case_links WHERE case_a=? AND case_b=? AND link_basis=? AND detail=?",
                  (a, b, basis, detail)).fetchone():
        return 0
    db.execute("INSERT INTO case_links (case_a,case_b,link_basis,entity_id,detail,status) VALUES (?,?,?,?,?, 'suggested')",
               (a, b, basis, entity_id, detail))
    return 1


def find_links(db, file_id, case_id, threshold):
    n = 0
    mine = db.execute("SELECT * FROM extracted_entities WHERE file_id=? AND status!='rejected'", (file_id,)).fetchall()
    for e in mine:
        others = db.execute("""SELECT DISTINCT i.case_id FROM extracted_entities x
            JOIN evidence_files f ON f.id=x.file_id JOIN evidence_items i ON i.id=f.item_id
            WHERE x.entity_type=? AND x.normalized_value=? AND i.case_id!=? AND x.status!='rejected'""",
                            (e["entity_type"], e["normalized_value"], case_id)).fetchall()
        for o in others:
            n += _add_link(db, case_id, o["case_id"], "entity", e["id"], f"{e['entity_type']}: {e['normalized_value']}")
    me = db.execute("SELECT phash FROM evidence_files WHERE id=?", (file_id,)).fetchone()
    if me and me["phash"]:
        for f in db.execute("""SELECT f.id, f.phash, i.case_id FROM evidence_files f JOIN evidence_items i ON i.id=f.item_id
                               WHERE f.phash IS NOT NULL AND i.case_id!=?""", (case_id,)):
            d = hamming(me["phash"], f["phash"])
            if d <= threshold:
                n += _add_link(db, case_id, f["case_id"], "phash", None,
                               f"صورتان متشابهتان: ملف {min(file_id, f['id'])} و ملف {max(file_id, f['id'])} (مسافة هامنغ {d})")
    return n


def review(db, user_id, link_id, decision):
    if decision not in ("confirmed", "rejected"):
        return False
    db.execute("UPDATE case_links SET status=?, reviewed_by=? WHERE id=?", (decision, user_id, link_id))
    db.commit()
    return True


def review_entity(db, user_id, entity_id, decision):
    if decision not in ("confirmed", "rejected"):
        return False
    db.execute("UPDATE extracted_entities SET status=?, reviewed_by=? WHERE id=?", (decision, user_id, entity_id))
    db.commit()
    return True
