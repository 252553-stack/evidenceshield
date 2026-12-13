"""استخراج البيانات الوصفية (EXIF) وفحص بنية PDF."""
import io
import re

from PIL import Image
from PIL.ExifTags import TAGS


def image_exif(data: bytes) -> dict:
    exif = Image.open(io.BytesIO(data)).getexif()
    if not exif:
        return {"exif": "غير متوفر"}          # نتيجة طبيعية وليست خطأ
    return {TAGS.get(k, str(k)): str(v)[:100] for k, v in exif.items()}


def pdf_structure(data: bytes) -> dict:
    """المُنتِج، تاريخا الإنشاء والتعديل، وعدد التحديثات المتتالية."""
    def grab(key):
        m = re.search(rb"/" + key + rb"\s*\(([^)]{0,80})\)", data)
        return m.group(1).decode("latin-1") if m else "غير متوفر"
    eofs = data.count(b"%%EOF")
    return {"producer": grab(b"Producer"), "creation_date": grab(b"CreationDate"),
            "mod_date": grab(b"ModDate"), "eof_markers": eofs,
            "incremental_updates": max(eofs - 1, 0)}
