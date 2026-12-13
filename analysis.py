"""التحليل: بيانات وصفية، بنية PDF، OCR، الكيانات، pHash. ثم اقتراح الروابط."""
import json

from data.db import now
from processing import metadata, ocr
from processing.phash import compute_phash
from services import custody, evidence, links


def _save(db, file_id, kind, result, user_id):
    db.execute("INSERT INTO analyses (file_id,type,result_json,created_by,created_at) VALUES (?,?,?,?,?)",
               (file_id, kind, json.dumps(result, ensure_ascii=False), user_id, now()))


def analyze_file(db, key, storage_dir, user, file_row, threshold):
    data, intact = evidence.read_file(db, key, storage_dir, file_row)
    if not intact:
        return False, "فشلت مطابقة البصمة بعد فك التشفير: الملف تغيّر", None
    item = db.execute("SELECT * FROM evidence_items WHERE id=?", (file_row["item_id"],)).fetchone()
    fid, summary = file_row["id"], {}
    # يُعاد التحليل من الصفر دون تكرار الكيانات
    db.execute("DELETE FROM analyses WHERE file_id=?", (fid,))
    db.execute("DELETE FROM extracted_entities WHERE file_id=? AND status='suggested'", (fid,))
    if file_row["real_type"] == "application/pdf":
        _save(db, fid, "pdf_structure", metadata.pdf_structure(data), user["id"])
    else:
        _save(db, fid, "metadata", metadata.image_exif(data), user["id"])
        text = ocr.run_ocr(data)
        _save(db, fid, "ocr", {"text": text}, user["id"])
        added = 0
        for etype, raw, norm in ocr.extract_entities(text):
            if db.execute("SELECT 1 FROM extracted_entities WHERE file_id=? AND entity_type=? AND normalized_value=?",
                          (fid, etype, norm)).fetchone():
                continue
            db.execute("""INSERT INTO extracted_entities (file_id,entity_type,value,normalized_value,status)
                          VALUES (?,?,?,?, 'suggested')""", (fid, etype, raw, norm))
            added += 1
        summary["entities"] = added
        ph = compute_phash(data)
        db.execute("UPDATE evidence_files SET phash=? WHERE id=?", (ph, fid))
    new_links = links.find_links(db, fid, item["case_id"], threshold)
    summary["links"] = new_links
    custody.append_event(db, "analysis_run", actor_id=user["id"], item_id=item["id"], case_id=item["case_id"],
                         commit=False, extra={"file_id": fid, **summary})
    db.commit()
    return True, "تم التحليل", summary
