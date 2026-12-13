"""المصادقة وإدارة المستخدمين. كلمات المرور تُخزَّن مجزّأة بـ bcrypt."""
import re

import bcrypt

from data.db import now
from services import custody

ROLES = ["examiner", "investigator", "custodian", "supervisor", "auditor"]
ROLE_AR = {"examiner": "فاحص", "investigator": "محقق", "custodian": "أمين أدلة",
           "supervisor": "مشرف", "auditor": "مدقق/مدير"}


def hash_password(plain: str) -> bytes:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt())


def check_password(plain: str, hashed: bytes) -> bool:
    return bcrypt.checkpw(plain.encode("utf-8"), hashed)


def create_user(db, username, password, role, actor_id=None):
    if not re.fullmatch(r"[A-Za-z0-9_.]{3,30}", username or ""):
        return False, "اسم المستخدم: 3 إلى 30 حرفاً لاتينياً أو رقماً"
    if role not in ROLES:
        return False, "دور غير صالح"
    if len(password or "") < 8:
        return False, "كلمة المرور 8 أحرف على الأقل"
    if db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
        return False, "اسم المستخدم موجود"
    cur = db.execute("INSERT INTO users (username,password_hash,role,active,created_at) VALUES (?,?,?,1,?)",
                     (username, hash_password(password), role, now()))
    custody.append_event(db, "user_created", actor_id=actor_id, commit=False,
                         extra={"user_id": cur.lastrowid, "role": role})
    db.commit()
    return True, cur.lastrowid


def login(db, username, password):
    """رسالة الخطأ عامة دائماً حتى لا تكشف أي معلومة."""
    u = db.execute("SELECT * FROM users WHERE username=? AND active=1", (username or "",)).fetchone()
    if u and check_password(password or "", u["password_hash"]):
        custody.append_event(db, "login", actor_id=u["id"])
        return u
    custody.append_event(db, "login_failed", extra={"username": (username or "")[:30]})
    return None
