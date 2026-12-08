import datetime
import hmac
import os
import secrets
import tempfile
import threading
import webbrowser
from functools import wraps
from flask import Flask, jsonify, redirect, render_template, request, send_file, session, url_for
import db

app = Flask(__name__)
app.secret_key = os.environ.get("MEHMONXONA_SECRET") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = datetime.timedelta(hours=8)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB limit

db.init_db()


def client_ip():
    return (request.headers.get("X-Forwarded-For") or request.remote_addr or "").split(",")[0].strip()


def ensure_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def get_session_user():
    u = session.get("user")
    if not u:
        return None
    if not db.is_session_valid(u["id"], u.get("session_version", 1)):
        session.clear()
        return None
    return u


def get_active_hotel_id():
    u = get_session_user()
    if not u:
        return None
    if u["role"] == "super_admin":
        return session.get("active_hotel_id") or 1
    return u["hotel_id"]


@app.before_request
def csrf_protect():
    if request.method in ("POST", "PUT", "DELETE") and request.path.startswith("/api/"):
        if request.path in ("/api/login", "/api/register-hotel", "/api/logout"):
            return
        expected = session.get("csrf_token", "")
        provided = request.headers.get("X-CSRF-Token", "")
        if not expected or not provided or not hmac.compare_digest(expected, provided):
            return jsonify({"error": "Xavfsizlik tekshiruvi (CSRF) rad etildi. Sahifani yangilang."}), 403


@app.after_request
def set_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if request.path.startswith("/api/") or request.path in ("/admin", "/super-admin"):
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return resp


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not get_session_user():
            return jsonify({"error": "Sessiya yakunlandi. Qaytadan kiring.", "auth_required": True}), 401
        return fn(*args, **kwargs)
    return wrapper


def super_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        u = get_session_user()
        if not u or u["role"] != "super_admin":
            return jsonify({"error": "Faqat Asosiy Super Admin ruxsatiga ega"}), 403
        return fn(*args, **kwargs)
    return wrapper


# ---- 5 REAL MULTI-PAGE ROUTES ----
@app.route("/")
def page_landing():
    return render_template("landing.html", user=get_session_user())


@app.route("/login")
def page_login():
    u = get_session_user()
    if u:
        return redirect(url_for("page_super_admin") if u["role"] == "super_admin" else url_for("page_admin"))
    return render_template("login.html")


@app.route("/register-hotel")
def page_register():
    return render_template("register.html")


@app.route("/admin")
def page_admin():
    if not get_session_user():
        return redirect(url_for("page_login"))
    return render_template("index.html", csrf_token=ensure_csrf_token())


@app.route("/super-admin")
def page_super_admin():
    u = get_session_user()
    if not u:
        return redirect(url_for("page_login"))
    if u["role"] != "super_admin":
        return redirect(url_for("page_admin"))
    return render_template("super_admin.html", csrf_token=ensure_csrf_token())


# ---- AUTH & SECURITY API ----
@app.route("/api/me", methods=["GET"])
def api_me():
    u = get_session_user()
    if not u:
        return jsonify({"user": None})
    return jsonify({"user": u, "active_hotel_id": get_active_hotel_id(), "csrf_token": ensure_csrf_token()})


@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(force=True)
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    totp_code = (data.get("totp_code") or "").strip()
    user, err, needs_2fa = db.verify_login(username, password, totp_code=totp_code, ip=client_ip())
    if err:
        return jsonify({"error": err, "needs_2fa": needs_2fa}), 401
    session.permanent = True
    session["user"] = user
    ensure_csrf_token()
    if user["role"] == "super_admin":
        hotels = db.list_hotels_summary()
        session["active_hotel_id"] = hotels[0]["id"] if hotels else 1
        redirect_to = "/super-admin"
    else:
        session["active_hotel_id"] = user["hotel_id"]
        redirect_to = "/admin"
    db.log_action(get_active_hotel_id(), user["username"], "LOGIN", "Tizim", "Muvaffaqiyatli kirdi", ip=client_ip())
    return jsonify({"ok": True, "user": user, "redirect_to": redirect_to})


@app.route("/api/logout", methods=["POST", "GET"])
def api_logout():
    u = get_session_user()
    if u:
        db.log_action(get_active_hotel_id(), u["username"], "LOGOUT", "Tizim", "Tizimdan chiqdi", ip=client_ip())
    session.clear()
    if request.method == "GET":
        return redirect(url_for("page_login"))
    return jsonify({"ok": True})


@app.route("/api/register-hotel", methods=["POST"])
def api_register_hotel():
    data = request.get_json(force=True)
    hname = (data.get("hotel_name") or "").strip()
    city = (data.get("city") or "").strip()
    owner = (data.get("owner_name") or "").strip()
    phone = (data.get("phone") or "").strip()
    if not hname or not city or not owner or not phone:
        return jsonify({"error": "Barcha maydonlarni to'ldiring"}), 400
    db.create_hotel_request(hname, city, owner, phone)
    return jsonify({"ok": True, "message": "So'rovingiz qabul qilindi! Tez orada Super Admin bog'lanadi."})


@app.route("/api/change-password", methods=["POST"])
@login_required
def api_change_password():
    data = request.get_json(force=True)
    ok, msg = db.change_admin_password(
        get_session_user()["id"],
        data.get("old_password") or "",
        data.get("new_password") or "",
    )
    if not ok:
        return jsonify({"error": msg}), 400
    session.clear()
    return jsonify({"ok": True, "message": msg, "relogin": True})


@app.route("/api/2fa/setup", methods=["POST"])
@login_required
def api_2fa_setup():
    secret, uri = db.setup_2fa(get_session_user()["id"])
    return jsonify({"ok": True, "secret": secret, "uri": uri})


@app.route("/api/2fa/enable", methods=["POST"])
@login_required
def api_2fa_enable():
    data = request.get_json(force=True)
    ok, msg = db.enable_2fa(get_session_user()["id"], (data.get("code") or "").strip())
    if not ok:
        return jsonify({"error": msg}), 400
    u = session["user"]
    u["totp_enabled"] = True
    session["user"] = u
    return jsonify({"ok": True, "message": msg})


@app.route("/api/state", methods=["GET"])
@login_required
def api_state():
    u = get_session_user()
    hid = get_active_hotel_id()
    state = db.get_hotel_state(hid)
    if not state:
        return jsonify({"error": "Mehmonxona topilmadi"}), 404
    state["currentUser"] = u
    state["csrfToken"] = ensure_csrf_token()
    return jsonify(state)


# ---- SUPER ADMIN API ----
@app.route("/api/super/overview", methods=["GET"])
@super_required
def api_super_overview():
    return jsonify({
        "user": get_session_user(),
        "csrf_token": ensure_csrf_token(),
        "hotels": db.list_hotels_summary(),
        "admins": db.list_all_admins(),
        "requests": db.list_hotel_requests(),
    })


@app.route("/api/super/switch-hotel", methods=["POST"])
@super_required
def api_super_switch():
    data = request.get_json(force=True)
    session["active_hotel_id"] = int(data.get("hotel_id"))
    return jsonify({"ok": True})


@app.route("/api/super/hotels", methods=["POST"])
@super_required
def api_super_create_hotel():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    city = (data.get("city") or "").strip()
    opening = int(data.get("opening_balance") or 0)
    if not name:
        return jsonify({"error": "Mehmonxona nomini kiriting"}), 400
    try:
        hid = db.create_hotel(name, city, opening, super_user=get_session_user()["username"])
        session["active_hotel_id"] = hid
    except Exception as e:
        return jsonify({"error": "Bu nomdagi mehmonxona mavjud yoki xatolik: " + str(e)}), 400
    return jsonify({"ok": True, "hotel_id": hid})


@app.route("/api/super/admins", methods=["POST"])
@super_required
def api_super_create_admin():
    data = request.get_json(force=True)
    hotel_id = int(data.get("hotel_id") or get_active_hotel_id() or 1)
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    full_name = (data.get("full_name") or "").strip()
    if not username or not password or not full_name:
        return jsonify({"error": "Login, ism va parolni kiriting"}), 400
    try:
        db.create_admin(hotel_id, username, password, full_name, role="hotel_admin", creator=get_session_user()["username"])
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"ok": True, "message": f"{full_name} ({username}) muvaffaqiyatli qo'shildi!"})


@app.route("/api/super/admins/<int:admin_id>", methods=["POST", "DELETE"])
@super_required
def api_super_manage_admin(admin_id):
    action = "delete" if request.method == "DELETE" else (request.get_json(force=True) or {}).get("action", "kick")
    ok, msg = db.kick_or_toggle_admin(admin_id, action=action, super_user=get_session_user()["username"])
    if not ok:
        return jsonify({"error": msg}), 400
    return jsonify({"ok": True, "message": msg})


# ---- HOTEL MODULES (22 BO'LIM) ----
@app.route("/api/modules/<module_name>", methods=["POST"])
@login_required
def api_add_module_record(module_name):
    data = request.get_json(force=True)
    title = (data.get("title") or "").strip()
    if not title:
        return jsonify({"error": "Sarlavha / nom kiritilmadi"}), 400
    db.add_module_record(
        get_active_hotel_id(),
        module_name,
        title,
        subtitle=(data.get("subtitle") or "").strip(),
        status=(data.get("status") or "Faol").strip(),
        amount=int(data.get("amount") or 0),
        date=(data.get("date") or "").strip(),
        admin_user=get_session_user()["username"],
    )
    return jsonify({"ok": True})


@app.route("/api/modules/status", methods=["POST"])
@login_required
def api_update_module_status():
    data = request.get_json(force=True)
    db.update_module_status(
        get_active_hotel_id(),
        int(data.get("id")),
        (data.get("status") or "").strip(),
        admin_user=get_session_user()["username"],
    )
    return jsonify({"ok": True})


@app.route("/api/modules/<int:record_id>", methods=["DELETE"])
@login_required
def api_delete_module_record(record_id):
    db.delete_module_record(get_active_hotel_id(), record_id, admin_user=get_session_user()["username"])
    return jsonify({"ok": True})


@app.route("/api/rooms/hk", methods=["POST"])
@login_required
def api_room_hk():
    data = request.get_json(force=True)
    db.update_room_hk(get_active_hotel_id(), data.get("name"), data.get("hk_status"), admin_user=get_session_user()["username"])
    return jsonify({"ok": True})


# ---- KIRIM / CHIQIM / EXCEL ----
@app.route("/api/kirim", methods=["POST"])
@login_required
def api_save_kirim():
    data = request.get_json(force=True)
    date_str = data.get("date")
    if not date_str:
        return jsonify({"error": "Sana kiritilmadi"}), 400
    db.upsert_kirim(
        get_active_hotel_id(), date_str, data.get("rooms", {}), data.get("paid"),
        payment_method=data.get("payment_method", "Naqd"), admin_user=get_session_user()["username"],
    )
    return jsonify({"ok": True})


@app.route("/api/kirim/pay-debt", methods=["POST"])
@login_required
def api_pay_debt():
    data = request.get_json(force=True)
    db.pay_kirim_debt(get_active_hotel_id(), data.get("date"), admin_user=get_session_user()["username"])
    return jsonify({"ok": True})


@app.route("/api/chiqim", methods=["POST"])
@login_required
def api_save_chiqim():
    data = request.get_json(force=True)
    date_str = data.get("date")
    category = (data.get("category") or "").strip()
    amount = int(data.get("amount") or 0)
    if not date_str or not category or amount <= 0:
        return jsonify({"error": "Sana, kategoriya va musbat summa talab qilinadi"}), 400
    db.upsert_chiqim(
        get_active_hotel_id(), date_str, category, amount,
        note=(data.get("note") or "").strip(),
        old_date=data.get("old_date"), old_category=data.get("old_category"),
        admin_user=get_session_user()["username"],
    )
    return jsonify({"ok": True})


@app.route("/api/chiqim", methods=["DELETE"])
@login_required
def api_delete_chiqim():
    data = request.get_json(force=True)
    db.delete_chiqim(get_active_hotel_id(), data.get("date"), data.get("category"), admin_user=get_session_user()["username"])
    return jsonify({"ok": True})


@app.route("/api/settings/opening-balance", methods=["POST"])
@login_required
def api_opening_balance():
    data = request.get_json(force=True)
    db.set_opening_balance(get_active_hotel_id(), int(data.get("openingBalance") or 0), admin_user=get_session_user()["username"])
    return jsonify({"ok": True})


@app.route("/api/rooms", methods=["POST"])
@login_required
def api_add_room():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    if not name:
        return jsonify({"error": "Xona nomi bo'sh"}), 400
    db.add_room(
        get_active_hotel_id(), name,
        room_type=data.get("room_type", "Standart"),
        default_price=int(data.get("default_price") or 350000),
        capacity=int(data.get("capacity") or 3),
        admin_user=get_session_user()["username"],
    )
    return jsonify({"ok": True})


@app.route("/api/rooms", methods=["DELETE"])
@login_required
def api_remove_room():
    data = request.get_json(force=True)
    db.remove_room(get_active_hotel_id(), data.get("name"), admin_user=get_session_user()["username"])
    return jsonify({"ok": True})


@app.route("/api/import-excel", methods=["POST"])
@login_required
def api_import_excel():
    if "file" not in request.files:
        return jsonify({"error": "Excel fayl tanlanmadi"}), 400
    f = request.files["file"]
    head = f.read(4)
    f.seek(0)
    if head != b"PK\x03\x04":
        return jsonify({"error": "Faqat haqiqiy .xlsx Excel fayl yuklash mumkin!"}), 400
    with tempfile.NamedTemporaryFile(delete=False, suffix=".xlsx") as tmp:
        f.save(tmp.name)
        tmp_path = tmp.name
    try:
        kind, count = db.import_excel_file(get_active_hotel_id(), tmp_path, admin_user=get_session_user()["username"])
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
    return jsonify({"ok": True, "kind": kind, "count": count})


@app.route("/api/export/excel", methods=["GET"])
@login_required
def api_export_excel():
    hid = get_active_hotel_id()
    out_path = os.path.join(tempfile.gettempdir(), f"mehmonxona_{hid}_hisobot.xlsx")
    db.export_to_excel(hid, out_path)
    return send_file(out_path, as_attachment=True, download_name=f"mehmonxona_{hid}_hisobot.xlsx")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5050))
    is_prod = "PORT" in os.environ
    host = "0.0.0.0" if is_prod else "127.0.0.1"
    if not is_prod and not os.environ.get("WERKZEUG_RUN_MAIN"):
        print(f"Mehmonxona Pro v6 (Enterprise Security) ishga tushmoqda: http://127.0.0.1:{port}")
        threading.Timer(1.0, lambda: webbrowser.open(f"http://127.0.0.1:{port}")).start()
    app.run(debug=not is_prod, host=host, port=port)
