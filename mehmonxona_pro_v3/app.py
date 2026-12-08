import os
import tempfile
import threading
import webbrowser
from functools import wraps
from flask import Flask, jsonify, render_template, request, send_file, session
import db

app = Flask(__name__)
app.secret_key = os.environ.get("MEHMONXONA_SECRET", "mehmonxona_multi_platform_secret_2026")
db.init_db()


def get_session_user():
    return session.get("user")


def get_active_hotel_id():
    u = get_session_user()
    if not u:
        return None
    if u["role"] == "super_admin":
        return session.get("active_hotel_id") or 1
    return u["hotel_id"]


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not get_session_user():
            return jsonify({"error": "Avval tizimga kiring", "auth_required": True}), 401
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


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/me", methods=["GET"])
def api_me():
    u = get_session_user()
    if not u:
        return jsonify({"user": None})
    return jsonify({"user": u, "active_hotel_id": get_active_hotel_id()})


@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(force=True)
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    user, err = db.verify_login(username, password)
    if err:
        return jsonify({"error": err}), 401
    session["user"] = user
    if user["role"] == "super_admin":
        hotels = db.list_hotels_summary()
        session["active_hotel_id"] = hotels[0]["id"] if hotels else 1
    else:
        session["active_hotel_id"] = user["hotel_id"]
    db.log_action(get_active_hotel_id(), user["username"], "LOGIN", "Platforma", "Tizimga kirdi")
    return jsonify({"ok": True, "user": user, "active_hotel_id": get_active_hotel_id()})


@app.route("/api/logout", methods=["POST"])
def api_logout():
    u = get_session_user()
    if u:
        db.log_action(get_active_hotel_id(), u["username"], "LOGOUT", "Platforma", "Tizimdan chiqdi")
    session.clear()
    return jsonify({"ok": True})


@app.route("/api/state", methods=["GET"])
@login_required
def api_state():
    u = get_session_user()
    hid = get_active_hotel_id()
    state = db.get_hotel_state(hid)
    if not state:
        return jsonify({"error": "Mehmonxona topilmadi"}), 404
    state["currentUser"] = u
    if u["role"] == "super_admin":
        state["superHotels"] = db.list_hotels_summary()
        state["superAdmins"] = db.list_all_admins()
    return jsonify(state)


# ---- SUPER ADMIN ENDPOINTS ----
@app.route("/api/super/switch-hotel", methods=["POST"])
@super_required
def api_super_switch():
    data = request.get_json(force=True)
    hid = int(data.get("hotel_id"))
    session["active_hotel_id"] = hid
    return jsonify({"ok": True, "active_hotel_id": hid})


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
        return jsonify({"error": "Xatolik: " + str(e)}), 400
    return jsonify({"ok": True, "hotel_id": hid})


@app.route("/api/super/hotels/<int:hotel_id>", methods=["DELETE"])
@super_required
def api_super_delete_hotel(hotel_id):
    if hotel_id == 1:
        return jsonify({"error": "Asosiy mehmonxonani o'chirish tavsiya etilmaydi"}), 400
    db.delete_hotel(hotel_id, super_user=get_session_user()["username"])
    if get_active_hotel_id() == hotel_id:
        session["active_hotel_id"] = 1
    return jsonify({"ok": True})


@app.route("/api/super/admins", methods=["POST"])
@super_required
def api_super_create_admin():
    data = request.get_json(force=True)
    hotel_id = int(data.get("hotel_id") or get_active_hotel_id())
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    full_name = (data.get("full_name") or "").strip()
    if not username or not password or not full_name:
        return jsonify({"error": "Login, ism va parolni kiriting"}), 400
    try:
        db.create_admin(hotel_id, username, password, full_name, role="hotel_admin", creator=get_session_user()["username"])
    except Exception as e:
        return jsonify({"error": "Bu login band: " + str(e)}), 400
    return jsonify({"ok": True})


@app.route("/api/super/admins/<int:admin_id>", methods=["POST", "DELETE"])
@super_required
def api_super_manage_admin(admin_id):
    if request.method == "DELETE":
        action = "delete"
    else:
        action = (request.get_json(force=True) or {}).get("action", "kick")
    ok, msg = db.kick_or_toggle_admin(admin_id, action=action, super_user=get_session_user()["username"])
    if not ok:
        return jsonify({"error": msg}), 400
    return jsonify({"ok": True, "message": msg})


# ---- HOTEL DATA ENDPOINTS (ISOLATED BY active_hotel_id) ----
@app.route("/api/kirim", methods=["POST"])
@login_required
def api_save_kirim():
    data = request.get_json(force=True)
    date_str = data.get("date")
    if not date_str:
        return jsonify({"error": "Sana kiritilmadi"}), 400
    db.upsert_kirim(get_active_hotel_id(), date_str, data.get("rooms", {}), data.get("paid"), admin_user=get_session_user()["username"])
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
    note = (data.get("note") or "").strip()
    if not date_str or not category or amount <= 0:
        return jsonify({"error": "Sana, kategoriya va musbat summa talab qilinadi"}), 400
    db.upsert_chiqim(
        get_active_hotel_id(), date_str, category, amount, note=note,
        old_date=data.get("old_date"), old_category=data.get("old_category"),
        admin_user=get_session_user()["username"]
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
    price = int(data.get("default_price") or 350000)
    cap = int(data.get("capacity") or 3)
    if not name:
        return jsonify({"error": "Xona nomi bo'sh"}), 400
    db.add_room(get_active_hotel_id(), name, price, cap, admin_user=get_session_user()["username"])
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


@app.route("/api/db/table/<table_name>", methods=["GET"])
@login_required
def api_db_table(table_name):
    u = get_session_user()
    is_super = u["role"] == "super_admin"
    return jsonify(db.get_table_rows(table_name, hotel_id=get_active_hotel_id(), is_super=is_super))


@app.route("/api/db/download", methods=["GET"])
@login_required
def api_db_download():
    return send_file(db.DB_PATH, as_attachment=True, download_name="mehmonxona_platform.db")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5050))
    is_prod = "PORT" in os.environ
    host = "0.0.0.0" if is_prod else "127.0.0.1"
    if not is_prod and not os.environ.get("WERKZEUG_RUN_MAIN"):
        print(f"Mehmonxona Pro v3 ishga tushmoqda: http://127.0.0.1:{port}")
        threading.Timer(1.0, lambda: webbrowser.open(f"http://127.0.0.1:{port}")).start()
    app.run(debug=not is_prod, host=host, port=port)
