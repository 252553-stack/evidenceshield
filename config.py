"""إعدادات النظام. المفاتيح تُقرأ من متغيرات البيئة أو من ملفات خارج قاعدة البيانات."""
import os

BASE = os.path.dirname(os.path.abspath(__file__))
INSTANCE = os.path.join(BASE, "instance")


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-change-me")
    DB_PATH = os.path.join(INSTANCE, "evidenceshield.db")
    PUBLIC_DB_PATH = os.path.join(INSTANCE, "public.db")      # بيئة التحقق العامة
    STORAGE_DIR = os.path.join(INSTANCE, "storage")           # الملفات المشفرة
    REPORTS_DIR = os.path.join(INSTANCE, "reports")           # تقارير PDF الصادرة
    KEYS_DIR = os.path.join(INSTANCE, "keys")                 # المفاتيح (لا تُرفع إلى GitHub)
    MAX_CONTENT_LENGTH = 20 * 1024 * 1024                     # 20MB
    PUBLIC_URL = os.environ.get("PUBLIC_URL", "http://127.0.0.1:5001")
    UNIT_NAME = "وحدة مكافحة الجرائم الإلكترونية (تجريبية)"
    PHASH_THRESHOLD = 10          # يُضبط بالتجربة على البيانات التجريبية
    WTF_CSRF_ENABLED = True
