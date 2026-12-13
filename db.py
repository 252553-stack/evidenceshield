"""طبقة البيانات: الاتصال بـ SQLite وإنشاء الجداول. كل الاستعلامات بمعاملات (?) لمنع حقن SQL."""
import os
import sqlite3
from datetime import datetime, timezone

SCHEMA = os.path.join(os.path.dirname(__file__), "schema.sql")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def init_db(db):
    with open(SCHEMA, encoding="utf-8") as f:
        db.executescript(f.read())
    db.commit()


def init_public_db(path):
    """بيئة التحقق العامة: جدول بصمات التقارير فقط."""
    db = sqlite3.connect(path)
    db.execute("""CREATE TABLE IF NOT EXISTS report_fingerprints (
        report_no TEXT PRIMARY KEY, pdf_sha256 TEXT NOT NULL, signature TEXT NOT NULL,
        status TEXT NOT NULL, issued_at TEXT NOT NULL, unit TEXT NOT NULL)""")
    db.commit()
    db.close()
