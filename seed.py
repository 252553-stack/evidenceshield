"""بيانات تجريبية فقط (لا بيانات حقيقية): مستخدمون وقضايا وهمية، وصور للرفع في demo_data/."""
import os
import random

from PIL import Image, ImageDraw, ImageFont

from app import create_app
from data import db as dbm
from services import auth, custody

PASSWORD = "Demo@1234"
USERS = [("examiner1", "examiner"), ("examiner2", "examiner"), ("investigator1", "investigator"),
         ("custodian1", "custodian"), ("supervisor1", "supervisor"), ("auditor1", "auditor")]
CASES = [("CY-2026-001", "احتيال استثمار وهمي", "استثمار وهمي"),
         ("CY-2026-002", "ابتزاز عبر وسائل التواصل", "ابتزاز"),
         ("CY-2026-003", "احتيال عبر تحويل مالي", "احتيال إلكتروني")]
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"


def make_chat_image(path, lines, seed):
    """لقطة محادثة مصنوعة يدوياً (تجريبية)."""
    random.seed(seed)
    img = Image.new("RGB", (1100, 120 + 70 * len(lines)), (236, 229, 221))
    d = ImageDraw.Draw(img)
    f = ImageFont.truetype(FONT, 34)
    for i, t in enumerate(lines):
        y = 40 + i * 70
        d.rounded_rectangle([40, y - 8, 1060, y + 52], 14, fill=(255, 255, 255) if i % 2 else (220, 248, 198))
        d.text((60, y), t, fill=(20, 20, 20), font=f)
    img.save(path)


def make_profile(path, size, seed):
    random.seed(seed)
    img = Image.new("RGB", (400, 400), (200, 210, 230))
    d = ImageDraw.Draw(img)
    for _ in range(40):
        x, y = random.randint(0, 350), random.randint(0, 350)
        d.ellipse([x, y, x + random.randint(30, 150), y + random.randint(30, 150)],
                  fill=tuple(random.randint(0, 255) for _ in range(3)))
    img.resize((size, size)).save(path)


def run():
    app = create_app()
    db = dbm.connect(app.config["DB_PATH"])
    if not db.execute("SELECT 1 FROM users").fetchone():
        for u, r in USERS:
            auth.create_user(db, u, PASSWORD, r)
        inv = db.execute("SELECT id FROM users WHERE username='investigator1'").fetchone()["id"]
        for ref, title, ct in CASES:
            cur = db.execute("INSERT INTO cases (reference_no,title,crime_type,investigator_id,created_at) VALUES (?,?,?,?,?)",
                             (ref, title, ct, inv, dbm.now()))
            custody.append_event(db, "case_created", actor_id=inv, case_id=cur.lastrowid)
        print("تم إنشاء المستخدمين والقضايا. كلمة المرور لكل المستخدمين:", PASSWORD)
    out = os.path.join(os.path.dirname(__file__), "demo_data")
    os.makedirs(out, exist_ok=True)
    make_chat_image(os.path.join(out, "case1_chat.png"),
                    ["Invest now! contact: 0791234567", "Send money to JO94CBJO0010000000000131000302",
                     "Link: https://fake-invest.example.com/pay", "Telegram: @fast_profit77"], 1)
    make_chat_image(os.path.join(out, "case2_chat.png"),
                    ["Please call me on +962 79 123 4567", "or I will send the photos", "my other number 0781112233"], 2)
    make_chat_image(os.path.join(out, "case3_receipt.png"),
                    ["Transfer receipt", "To: JO94CBJO0010000000000131000302", "Amount: 450 JOD"], 3)
    make_profile(os.path.join(out, "profile_case1.png"), 400, 7)
    make_profile(os.path.join(out, "profile_case2_resized.png"), 260, 7)   # الصورة نفسها بحجم مختلف
    print("صور تجريبية في:", out)
    db.close()


if __name__ == "__main__":
    run()
