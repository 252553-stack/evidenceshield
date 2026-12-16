"""OCR واستخراج الكيانات بالتعبيرات النمطية (Regex) وتوحيد صيغتها."""
import io
import re

import pytesseract
from PIL import Image, ImageOps

# الأرقام الهندية والفارسية إلى لاتينية
DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")

PHONE_RE = re.compile(r"(?<![\w])(?:\+|00)?\d[\d\s\-]{7,14}\d(?![\w])")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)
USER_RE = re.compile(r"(?<![\w.])@[A-Za-z0-9_.]{3,30}")


def run_ocr(image_bytes: bytes) -> str:
    img = Image.open(io.BytesIO(image_bytes))
    img = ImageOps.grayscale(img)                      # تحسين: تدرج رمادي
    if img.width < 1000:                               # تكبير الصور الصغيرة لتحسين القراءة
        img = img.resize((img.width * 2, img.height * 2))
    return pytesseract.image_to_string(img, lang="ara+eng")


def normalize_phone(raw: str) -> str:
    d = re.sub(r"\D", "", raw.translate(DIGITS))
    if d.startswith("00"):
        d = d[2:]
    if d.startswith("0"):
        d = "962" + d[1:]            # افتراض مبسط للبيانات التجريبية: أرقام أردنية
    return d


def normalize(entity_type: str, value: str) -> str:
    value = value.translate(DIGITS)
    if entity_type == "phone":
        return normalize_phone(value)
    if entity_type == "account":
        return re.sub(r"\s", "", value).upper()
    if entity_type == "url":
        v = re.sub(r"^https?://", "", value.strip().rstrip(".,;)"), flags=re.I)
        return v.lower().rstrip("/")
    if entity_type == "username":
        return value.strip().lower()
    return value.strip()


def extract_entities(text: str):
    """يعيد قائمة (النوع، القيمة كما ظهرت، القيمة الموحدة) بلا تكرار."""
    text = text.translate(DIGITS)
    found, seen = [], set()

    def add(t, v):
        n = normalize(t, v)
        if n and (t, n) not in seen:
            seen.add((t, n))
            found.append((t, v.strip(), n))

    for m in URL_RE.findall(text):
        add("url", m)
    text_wo_urls = URL_RE.sub(" ", text)
    for m in IBAN_RE.findall(text_wo_urls):
        add("account", m)
    for m in PHONE_RE.findall(IBAN_RE.sub(" ", text_wo_urls)):
        if len(re.sub(r"\D", "", m)) >= 9:
            add("phone", m)
    for m in USER_RE.findall(text_wo_urls):
        add("username", m)
    return found
