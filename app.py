"""طبقة العرض: مسارات Flask. لا تحتوي منطق عمل، وتستدعي طبقة الخدمات فقط."""
import io
import os
import re
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request, send_file, session, url_for)
from flask_wtf.csrf import CSRFProtect

from config import Config
from data import db as dbm
from processing import crypto
from services import access, analysis, auth, custody, evidence, links, permissions, reports
from services.auth import ROLE_AR

CRIME_TYPES = ["احتيال إلكتروني", "ابتزاز", "استثمار وهمي", "اختراق حسابات", "أخرى"]


def create_app(config=None):
    app = Flask(__name__, template_folder="presentation/templates", static_folder="presentation/static")
    app.config.from_object(Config)
    if config:
        app.config.update(config)
    for d in (app.config["STORAGE_DIR"], app.config["REPORTS_DIR"], app.config["KEYS_DIR"],
              os.path.dirname(app.config["DB_PATH"])):
        os.makedirs(d, exist_ok=True)
    boot = dbm.connect(app.config["DB_PATH"])
    dbm.init_db(boot)
    boot.close()
    dbm.init_public_db(app.config["PUBLIC_DB_PATH"])
    app.config["ENC_KEY"] = crypto.load_encryption_key(app.config["KEYS_DIR"])
    app.config["SIGN_KEY"] = crypto.load_signing_key(app.config["KEYS_DIR"])
    CSRFProtect(app)

    def db():
        if "db" not in g:
            g.db = dbm.connect(app.config["DB_PATH"])
        return g.db

    @app.teardown_appcontext
    def close(_):
        d = g.pop("db", None)
        if d:
            d.close()

    @app.before_request
    def load_user():
        g.user = None
        if session.get("uid"):
            g.user = db().execute("SELECT * FROM users WHERE id=? AND active=1", (session["uid"],)).fetchone()

    @app.context_processor
    def ctx():
        return {"ROLE_AR": ROLE_AR, "user": g.get("user"), "can": lambda a: g.user and permissions.allowed(g.user["role"], a)}

    def login_required(f):
        @wraps(f)
        def w(*a, **k):
            if not g.user:
                return redirect(url_for("login"))
            return f(*a, **k)
        return w

    def need(action):
        def deco(f):
            @wraps(f)
            def w(*a, **k):
                if not g.user:
                    return redirect(url_for("login"))
                if not permissions.allowed(g.user["role"], action):
                    abort(403)           # الفحص في الخادم، لا يكفي إخفاء الأزرار
                return f(*a, **k)
            return w
        return deco

    def get_or_404(sql, args):
        r = db().execute(sql, args).fetchone()
        if not r:
            abort(404)
        return r

    # ---------- الدخول ----------
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            u = auth.login(db(), request.form.get("username", ""), request.form.get("password", ""))
            if u:
                session.clear()
                session["uid"] = u["id"]
                return redirect(url_for("index"))
            flash("بيانات الدخول غير صحيحة", "error")
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    @login_required
    def index():
        role = g.user["role"]
        if role == "auditor":
            return redirect(url_for("audit"))
        if role == "supervisor":
            rows = db().execute("SELECT * FROM cases ORDER BY id DESC").fetchall()
        elif role == "investigator":
            rows = db().execute("SELECT * FROM cases WHERE investigator_id=? ORDER BY id DESC", (g.user["id"],)).fetchall()
        else:
            rows = db().execute("""SELECT DISTINCT c.* FROM cases c JOIN evidence_items i ON i.case_id=c.id
                WHERE i.received_by=? OR i.current_custodian=? ORDER BY c.id DESC""", (g.user["id"], g.user["id"])).fetchall()
        reps = []
        if role == "supervisor":
            reps = db().execute("SELECT r.*, c.reference_no FROM reports r JOIN cases c ON c.id=r.case_id WHERE r.status='submitted'").fetchall()
        pend = db().execute("""SELECT i.id FROM evidence_items i JOIN custody_events e ON e.item_id=i.id
            WHERE e.event_type='transfer_initiated' AND e.to_user=? AND NOT EXISTS (SELECT 1 FROM custody_events e2
            WHERE e2.item_id=i.id AND e2.seq>e.seq AND e2.event_type='transfer_confirmed')""", (g.user["id"],)).fetchall()
        return render_template("index.html", cases=rows, reports=reps, pending=pend)

    # ---------- القضايا (F3) ----------
    @app.route("/cases/new", methods=["GET", "POST"])
    @need("create_case")
    def case_new():
        if request.method == "POST":
            ref, title, ct = (request.form.get(k, "").strip() for k in ("reference_no", "title", "crime_type"))
            if not re.fullmatch(r"[A-Za-z0-9\-/]{3,30}", ref):
                flash("الرقم المرجعي: 3 إلى 30 رمزاً (حروف لاتينية وأرقام و - /)", "error")
            elif not 3 <= len(title) <= 200 or ct not in CRIME_TYPES:
                flash("العنوان 3 إلى 200 حرف ونوع الجريمة من القائمة", "error")
            elif db().execute("SELECT 1 FROM cases WHERE reference_no=?", (ref,)).fetchone():
                flash("الرقم المرجعي موجود", "error")
            else:
                cur = db().execute("INSERT INTO cases (reference_no,title,crime_type,investigator_id,created_at) VALUES (?,?,?,?,?)",
                                   (ref, title, ct, g.user["id"], dbm.now()))
                custody.append_event(db(), "case_created", actor_id=g.user["id"], case_id=cur.lastrowid)
                return redirect(url_for("case_view", cid=cur.lastrowid))
        return render_template("case_new.html", crime_types=CRIME_TYPES)

    @app.route("/cases/<int:cid>")
    @login_required
    def case_view(cid):
        case = get_or_404("SELECT * FROM cases WHERE id=?", (cid,))
        if not access.can_view_case(db(), g.user, cid):
            abort(403)
        items = db().execute("SELECT * FROM evidence_items WHERE case_id=?", (cid,)).fetchall()
        ents = db().execute("""SELECT x.*, f.original_name FROM extracted_entities x JOIN evidence_files f ON f.id=x.file_id
            JOIN evidence_items i ON i.id=f.item_id WHERE i.case_id=? ORDER BY x.id""", (cid,)).fetchall()
        lks = db().execute("""SELECT l.*, ca.reference_no ra, cb.reference_no rb FROM case_links l
            JOIN cases ca ON ca.id=l.case_a JOIN cases cb ON cb.id=l.case_b WHERE l.case_a=? OR l.case_b=?""", (cid, cid)).fetchall()
        reps = db().execute("SELECT * FROM reports WHERE case_id=? ORDER BY id DESC", (cid,)).fetchall()
        return render_template("case_view.html", case=case, items=items, ents=ents, links=lks, reps=reps)

    # ---------- تسجيل دليل (F4) ----------
    @app.route("/cases/<int:cid>/items/new", methods=["GET", "POST"])
    @need("register_evidence")
    def item_new(cid):
        case = get_or_404("SELECT * FROM cases WHERE id=?", (cid,))
        if request.method == "POST":
            f = request.files.get("file")
            if not f:
                flash("اختر ملفاً", "error")
            else:
                ok, msg, iid = evidence.register_item(db(), app.config["ENC_KEY"], app.config["STORAGE_DIR"], g.user,
                                                      cid, request.form, f.filename, f.read())
                flash(msg, "ok" if ok else "error")
                if ok:
                    return redirect(url_for("item_view", iid=iid))
        return render_template("item_new.html", case=case, methods=evidence.ACQUISITION)

    @app.route("/items/<int:iid>")
    @login_required
    def item_view(iid):
        item = get_or_404("SELECT * FROM evidence_items WHERE id=?", (iid,))
        if not access.can_view_item(db(), g.user, item):
            abort(403)
        files = db().execute("SELECT * FROM evidence_files WHERE item_id=?", (iid,)).fetchall()
        events = db().execute("""SELECT e.*, a.username actor FROM custody_events e LEFT JOIN users a ON a.id=e.actor_id
            WHERE e.item_id=? ORDER BY e.seq""", (iid,)).fetchall()
        anal = {f["id"]: db().execute("SELECT * FROM analyses WHERE file_id=?", (f["id"],)).fetchall() for f in files}
        ents = db().execute("""SELECT x.* FROM extracted_entities x JOIN evidence_files f ON f.id=x.file_id
            WHERE f.item_id=?""", (iid,)).fetchall()
        targets = db().execute("SELECT id,username,role FROM users WHERE active=1 AND role IN ('examiner','custodian') AND id!=?",
                               (g.user["id"],)).fetchall()
        return render_template("item_view.html", item=item, files=files, events=events, anal=anal, ents=ents,
                               targets=targets, pending=evidence.pending_transfer(db(), iid))

    @app.post("/items/<int:iid>/transfer")
    @need("transfer_custody")
    def item_transfer(iid):
        item = get_or_404("SELECT * FROM evidence_items WHERE id=?", (iid,))
        ok, msg = evidence.initiate_transfer(db(), g.user, item, request.form.get("to_user", type=int),
                                             request.form.get("reason", ""))
        flash(msg, "ok" if ok else "error")
        return redirect(url_for("item_view", iid=iid))

    @app.post("/items/<int:iid>/confirm")
    @need("transfer_custody")
    def item_confirm(iid):
        item = get_or_404("SELECT * FROM evidence_items WHERE id=?", (iid,))
        ok, msg = evidence.confirm_transfer(db(), g.user, item)
        flash(msg, "ok" if ok else "error")
        return redirect(url_for("item_view", iid=iid))

    # ---------- عرض الدليل (مموّه افتراضياً، يُكشف بسبب يُسجَّل) FR-25 ----------
    @app.route("/files/<int:fid>/reveal", methods=["GET", "POST"])
    @need("view_evidence")
    def file_reveal(fid):
        f = get_or_404("SELECT * FROM evidence_files WHERE id=?", (fid,))
        item = get_or_404("SELECT * FROM evidence_items WHERE id=?", (f["item_id"],))
        if not access.can_view_item(db(), g.user, item):
            abort(403)
        if request.method == "POST":
            reason = request.form.get("reason", "").strip()
            if len(reason) < 3:
                flash("سبب الكشف إلزامي", "error")
            else:
                data, intact = evidence.read_file(db(), app.config["ENC_KEY"], app.config["STORAGE_DIR"], f)
                custody.append_event(db(), "evidence_revealed", actor_id=g.user["id"], item_id=item["id"],
                                     case_id=item["case_id"], reason=reason, extra={"file_id": fid, "hash_ok": intact})
                if not intact:
                    flash("تحذير: البصمة لا تطابق المسجلة", "error")
                    return redirect(url_for("item_view", iid=item["id"]))
                return send_file(io.BytesIO(data), mimetype=f["real_type"], download_name=f["original_name"])
        return render_template("reveal.html", f=f, item=item)

    @app.post("/files/<int:fid>/analyze")
    @need("run_analysis")
    def file_analyze(fid):
        f = get_or_404("SELECT * FROM evidence_files WHERE id=?", (fid,))
        item = get_or_404("SELECT * FROM evidence_items WHERE id=?", (f["item_id"],))
        if not access.can_view_item(db(), g.user, item):
            abort(403)
        ok, msg, summ = analysis.analyze_file(db(), app.config["ENC_KEY"], app.config["STORAGE_DIR"], g.user, f,
                                              app.config["PHASH_THRESHOLD"])
        flash(msg + (f" — كيانات جديدة: {summ.get('entities', 0)}، روابط مقترحة: {summ['links']}" if ok else ""),
              "ok" if ok else "error")
        return redirect(url_for("item_view", iid=item["id"]))

    # ---------- مراجعة الكيانات والروابط (F6) ----------
    @app.post("/entities/<int:eid>/review")
    @need("review_entities")
    def entity_review(eid):
        e = get_or_404("SELECT x.*, i.case_id FROM extracted_entities x JOIN evidence_files f ON f.id=x.file_id JOIN evidence_items i ON i.id=f.item_id WHERE x.id=?", (eid,))
        if not access.can_view_case(db(), g.user, e["case_id"]):
            abort(403)
        links.review_entity(db(), g.user["id"], eid, request.form.get("decision"))
        return redirect(url_for("case_view", cid=e["case_id"]))

    @app.post("/links/<int:lid>/review")
    @need("review_entities")
    def link_review(lid):
        l = get_or_404("SELECT * FROM case_links WHERE id=?", (lid,))
        back = request.form.get("back", type=int) or l["case_a"]
        if not (access.can_view_case(db(), g.user, l["case_a"]) or access.can_view_case(db(), g.user, l["case_b"])):
            abort(403)
        links.review(db(), g.user["id"], lid, request.form.get("decision"))
        return redirect(url_for("case_view", cid=back))

    # ---------- التقارير (F7) ----------
    @app.route("/cases/<int:cid>/reports/new", methods=["GET", "POST"])
    @need("write_report")
    def report_new(cid):
        case = get_or_404("SELECT * FROM cases WHERE id=?", (cid,))
        if not access.can_view_case(db(), g.user, cid):
            abort(403)
        if request.method == "POST":
            ok, msg, rid = reports.create_draft(db(), g.user, cid, request.form.get("findings"))
            flash(msg, "ok" if ok else "error")
            if ok:
                return redirect(url_for("report_view", rid=rid))
        return render_template("report_new.html", case=case)

    @app.route("/reports/<int:rid>")
    @login_required
    def report_view(rid):
        r = get_or_404("SELECT r.*, c.reference_no, c.title FROM reports r JOIN cases c ON c.id=r.case_id WHERE r.id=?", (rid,))
        if not access.can_view_case(db(), g.user, r["case_id"]):
            abort(403)
        return render_template("report_view.html", r=r)

    def _report_action(rid, action):
        r = get_or_404("SELECT * FROM reports WHERE id=?", (rid,))
        if not access.can_view_case(db(), g.user, r["case_id"]):
            abort(403)
        return r

    @app.post("/reports/<int:rid>/submit")
    @need("write_report")
    def report_submit(rid):
        r = _report_action(rid, "submit")
        ok, msg = reports.submit(db(), g.user, r)
        flash(msg, "ok" if ok else "error")
        return redirect(url_for("report_view", rid=rid))

    @app.post("/reports/<int:rid>/approve")
    @need("approve_report")
    def report_approve(rid):
        r = _report_action(rid, "approve")
        ok, msg = reports.approve(db(), app.config, app.config["SIGN_KEY"], g.user, r)
        flash(msg, "ok" if ok else "error")
        return redirect(url_for("report_view", rid=rid))

    @app.post("/reports/<int:rid>/return")
    @need("approve_report")
    def report_return(rid):
        r = _report_action(rid, "return")
        ok, msg = reports.return_report(db(), g.user, r, request.form.get("note"))
        flash(msg, "ok" if ok else "error")
        return redirect(url_for("report_view", rid=rid))

    @app.post("/reports/<int:rid>/revoke")
    @need("revoke_report")
    def report_revoke(rid):
        r = _report_action(rid, "revoke")
        ok, msg = reports.revoke(db(), app.config, g.user, r, request.form.get("reason"))
        flash(msg, "ok" if ok else "error")
        return redirect(url_for("report_view", rid=rid))

    @app.route("/reports/<int:rid>/pdf")
    @login_required
    def report_pdf(rid):
        r = _report_action(rid, "pdf")
        if not r["pdf_path"]:
            abort(404)
        custody.append_event(db(), "report_exported", actor_id=g.user["id"], case_id=r["case_id"], extra={"report_id": rid})
        return send_file(os.path.join(app.config["REPORTS_DIR"], r["pdf_path"]), mimetype="application/pdf",
                         download_name=r["pdf_path"])

    # ---------- التدقيق وفحص السلسلة ----------
    @app.route("/audit")
    @need("view_audit")
    def audit():
        ok, msg, at = custody.verify_chain(db())
        evs = db().execute("""SELECT e.*, a.username actor FROM custody_events e LEFT JOIN users a ON a.id=e.actor_id
            ORDER BY e.seq DESC LIMIT 200""").fetchall()
        return render_template("audit.html", ok=ok, msg=msg, at=at, events=evs)

    # ---------- إدارة المستخدمين (F2) ----------
    @app.route("/users", methods=["GET", "POST"])
    @need("manage_users")
    def users():
        if request.method == "POST":
            ok, res = auth.create_user(db(), request.form.get("username", "").strip(), request.form.get("password", ""),
                                       request.form.get("role"), g.user["id"])
            flash("تم إنشاء المستخدم" if ok else res, "ok" if ok else "error")
        rows = db().execute("SELECT id,username,role,active FROM users ORDER BY id").fetchall()
        return render_template("users.html", rows=rows, roles=auth.ROLES)

    @app.post("/users/<int:uid>/toggle")
    @need("manage_users")
    def user_toggle(uid):
        u = get_or_404("SELECT * FROM users WHERE id=?", (uid,))
        if u["id"] != g.user["id"]:
            db().execute("UPDATE users SET active=1-active WHERE id=?", (uid,))
            custody.append_event(db(), "user_toggled", actor_id=g.user["id"], extra={"user_id": uid})
        return redirect(url_for("users"))

    @app.errorhandler(403)
    def e403(_):
        return render_template("error.html", msg="غير مسموح لك بهذا الإجراء"), 403

    @app.errorhandler(404)
    def e404(_):
        return render_template("error.html", msg="الصفحة غير موجودة"), 404

    return app


if __name__ == "__main__":
    create_app().run(port=5000, debug=False)
