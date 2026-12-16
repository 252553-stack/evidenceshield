"""السلسلة المتجزئة (Hash Chain): سجل أحداث عام مرتب برقم تسلسلي seq."""
import hashlib
import json
import sqlite3

from data.db import now

GENESIS = "0" * 64


def canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def compute_hash(seq, prev_hash, event_type, actor_id, item_id, case_id, payload, timestamp) -> str:
    fields = [seq, prev_hash, event_type, actor_id, item_id, case_id, payload, timestamp]
    return hashlib.sha256("|".join("" if x is None else str(x) for x in fields).encode("utf-8")).hexdigest()


def append_event(db, event_type, actor_id=None, item_id=None, case_id=None,
                 from_user=None, to_user=None, reason=None, extra=None, commit=True):
    payload_d = {"from": from_user, "to": to_user, "reason": reason}
    if extra:
        payload_d.update(extra)
    payload = canonical(payload_d)
    ts = now()
    for _ in range(5):                      # إعادة المحاولة عند تعارض seq
        last = db.execute("SELECT seq, event_hash FROM custody_events ORDER BY seq DESC LIMIT 1").fetchone()
        seq = (last["seq"] + 1) if last else 1
        prev = last["event_hash"] if last else GENESIS
        h = compute_hash(seq, prev, event_type, actor_id, item_id, case_id, payload, ts)
        try:
            db.execute("""INSERT INTO custody_events
                (seq,item_id,case_id,event_type,actor_id,from_user,to_user,reason,payload,timestamp,prev_hash,event_hash)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (seq, item_id, case_id, event_type, actor_id, from_user, to_user, reason, payload, ts, prev, h))
            if commit:
                db.commit()
            return seq, h
        except sqlite3.IntegrityError:
            db.rollback()
    raise RuntimeError("تعذر تسجيل الحدث")


def verify_chain(db):
    """يعيد (سليمة؟، رسالة، موضع الكسر أو None)."""
    prev = GENESIS
    expected = 1
    for e in db.execute("SELECT * FROM custody_events ORDER BY seq"):
        if e["seq"] != expected:
            return False, f"فجوة في الأرقام قبل seq={expected} (حذف محتمل)", expected
        if e["prev_hash"] != prev:
            return False, f"كسر في الربط عند seq={e['seq']}", e["seq"]
        h = compute_hash(e["seq"], e["prev_hash"], e["event_type"], e["actor_id"], e["item_id"],
                         e["case_id"], e["payload"], e["timestamp"])
        if h != e["event_hash"]:
            return False, f"تعديل في بيانات الحدث seq={e['seq']}", e["seq"]
        p = json.loads(e["payload"])
        if (p.get("from"), p.get("to"), p.get("reason")) != (e["from_user"], e["to_user"], e["reason"]):
            return False, f"تعديل في أعمدة الحدث seq={e['seq']}", e["seq"]
        prev = e["event_hash"]
        expected += 1
    return True, "السلسلة سليمة", None


def chain_head(db) -> str:
    r = db.execute("SELECT event_hash FROM custody_events ORDER BY seq DESC LIMIT 1").fetchone()
    return r["event_hash"] if r else GENESIS
