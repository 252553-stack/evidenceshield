"""التحقق من الملفات المرفوعة: النوع الحقيقي (Magic Bytes) بقائمة بيضاء، والحجم، والاسم."""
import os
import re

import magic

ALLOWED_TYPES = {"image/jpeg", "image/png", "application/pdf"}
MAX_SIZE = 20 * 1024 * 1024


def real_type(data: bytes) -> str:
    return magic.from_buffer(data[:4096], mime=True)


def check_file(data: bytes):
    """يعيد (مقبول، النوع الحقيقي، رسالة)."""
    if not data:
        return False, "", "الملف فارغ"
    if len(data) > MAX_SIZE:
        return False, "", "حجم الملف يتجاوز 20MB"
    t = real_type(data)
    if t not in ALLOWED_TYPES:
        return False, t, "نوع الملف غير مسموح"
    return True, t, "ok"


def safe_name(name: str) -> str:
    """تنظيف الاسم الأصلي: يُحفظ كبيانات فقط ولا يُستخدم مساراً."""
    name = os.path.basename(name or "file")
    name = re.sub(r"[\x00-\x1f<>:\"|?*\\/]", "_", name)
    return name[:120] or "file"
