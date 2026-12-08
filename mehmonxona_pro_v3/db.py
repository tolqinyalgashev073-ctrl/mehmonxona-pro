import base64
import datetime
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import struct
import time
import openpyxl

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "mehmonxona_platform.db")
SEED_PATH = os.path.join(BASE_DIR, "seed_data.json")


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 150000)
    return f"pbkdf2_sha256$150000${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        parts = stored_hash.split("$")
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            return False
        iters = int(parts[1])
        salt = parts[2]
        expected = parts[3]
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iters)
        return hmac.compare_digest(dk.hex(), expected)
    except Exception:
        return False


def validate_password_strength(password: str):
    if len(password) < 8:
        return False, "Parol kamida 8 ta belgidan iborat bo'lishi kerak"
    if not any(c.isdigit() for c in password) or not any(c.isalpha() for c in password):
        return False, "Parolda kamida 1 ta harf va 1 ta raqam bo'lishi shart"
    return True, None


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("utf-8")


def verify_totp_code(secret_b32: str, code: str, window: int = 1) -> bool:
    if not secret_b32 or not code or not code.isdigit() or len(code) != 6:
        return False
    try:
        key = base64.b32decode(secret_b32.upper())
        counter = int(time.time() // 30)
        for offset in range(-window, window + 1):
            msg = struct.pack(">Q", counter + offset)
            digest = hmac.new(key, msg, hashlib.sha1).digest()
            pos = digest[-1] & 0x0F
            truncated = struct.unpack(">I", digest[pos:pos + 4])[0] & 0x7FFFFFFF
            otp = f"{truncated % 1000000:06d}"
            if hmac.compare_digest(otp, code):
                return True
    except Exception:
        return False
    return False


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def infer_group(cat: str) -> str:
    c = cat.lower().strip()
    if c in {"hasan aka", "lola xola", "bugalter", "fayoz", "alisher", "ustaga"}:
        return "Ish haqi va shaxslar"
    if c == "bank":
        return "Bank va moliya"
    if c in {"wifi", "svet", "gaz", "musur", "suv", "gaz qarz", "telefon", "e mehmon"}:
        return "Kommunal va xizmatlar"
    if c in {
        "kafel kley", "dastavka", "sement", "prokat perfa",
        "lampochka", "kafel", "balgarka zapcast", "linolum", "komputer kabel"
    }:
        return "Ta'mirlash va qurilish"
    return "Xo'jalik va oziq-ovqat"


def init_db():
    conn = get_conn()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS hotels (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            city TEXT DEFAULT '',
            opening_balance INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hotel_id INTEGER REFERENCES hotels(id) ON DELETE CASCADE,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'hotel_admin',
            is_active INTEGER NOT NULL DEFAULT 1,
            session_version INTEGER NOT NULL DEFAULT 1,
            totp_secret TEXT DEFAULT '',
            totp_enabled INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS hotel_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hotel_name TEXT NOT NULL,
            city TEXT NOT NULL,
            owner_name TEXT NOT NULL,
            phone TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Kutilmoqda',
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            key TEXT PRIMARY KEY,
            failures INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT DEFAULT ''
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS rooms (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hotel_id INTEGER NOT NULL REFERENCES hotels(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            room_type TEXT DEFAULT 'Standart',
            default_price INTEGER DEFAULT 350000,
            capacity INTEGER DEFAULT 3,
            hk_status TEXT DEFAULT 'Toza',
            sort_order INTEGER DEFAULT 0,
            UNIQUE(hotel_id, name)
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS categories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hotel_id INTEGER NOT NULL REFERENCES hotels(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            group_name TEXT NOT NULL DEFAULT 'Xo''jalik va oziq-ovqat',
            UNIQUE(hotel_id, name)
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS kirimlar (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hotel_id INTEGER NOT NULL REFERENCES hotels(id) ON DELETE CASCADE,
            date TEXT NOT NULL,
            rooms_json TEXT NOT NULL,
            total INTEGER NOT NULL DEFAULT 0,
            paid INTEGER NOT NULL DEFAULT 0,
            unpaid INTEGER NOT NULL DEFAULT 0,
            payment_method TEXT DEFAULT 'Naqd',
            updated_at TEXT DEFAULT '',
            UNIQUE(hotel_id, date)
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS chiqimlar (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hotel_id INTEGER NOT NULL REFERENCES hotels(id) ON DELETE CASCADE,
            date TEXT NOT NULL,
            category TEXT NOT NULL,
            amount INTEGER NOT NULL DEFAULT 0,
            note TEXT DEFAULT '',
            created_at TEXT DEFAULT '',
            UNIQUE(hotel_id, date, category)
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS module_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hotel_id INTEGER NOT NULL REFERENCES hotels(id) ON DELETE CASCADE,
            module TEXT NOT NULL,
            title TEXT NOT NULL,
            subtitle TEXT DEFAULT '',
            status TEXT DEFAULT 'Faol',
            amount INTEGER DEFAULT 0,
            date TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hotel_id INTEGER,
            admin_username TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            details TEXT DEFAULT '',
            ip_address TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
    """)

    cur.execute("CREATE INDEX IF NOT EXISTS idx_kirim_hotel_date ON kirimlar(hotel_id, date)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_chiqim_hotel_date ON chiqimlar(hotel_id, date)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_mod_hotel ON module_records(hotel_id, module)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_hotel ON audit_logs(hotel_id, id DESC)")

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cur.execute("SELECT COUNT(*) FROM admins WHERE role = 'super_admin'")
    if cur.fetchone()[0] == 0:
        cur.execute(
            """
            INSERT OR IGNORE INTO admins (hotel_id, username, password_hash, full_name, role, is_active, session_version, created_at)
            VALUES (NULL, ?, ?, ?, 'super_admin', 1, 1, ?)
            """,
            ("superadmin", hash_password("Super@2026!"), "Platforma Egasi (Super Admin)", now),
        )

    cur.execute("SELECT COUNT(*) FROM hotels")
    if cur.fetchone()[0] == 0:
        opening = 1822000
        seed = None
        if os.path.exists(SEED_PATH):
            with open(SEED_PATH, "r", encoding="utf-8") as f:
                seed = json.load(f)
                opening = int(seed.get("openingBalance", 1822000))

        cur.execute(
            "INSERT INTO hotels (name, city, opening_balance, is_active, created_at) VALUES (?, ?, ?, 1, ?)",
            ("Asosiy Mehmonxona", "Samarqand", opening, now),
        )
        hotel_id = cur.lastrowid

        cur.execute(
            """
            INSERT OR IGNORE INTO admins (hotel_id, username, password_hash, full_name, role, is_active, session_version, created_at)
            VALUES (?, ?, ?, ?, 'hotel_admin', 1, 1, ?)
            """,
            (hotel_id, "admin", hash_password("Admin@2026!"), "Asosiy Mehmonxona Admini", now),
        )

        if seed:
            for idx, rname in enumerate(seed.get("rooms", [])):
                cur.execute(
                    "INSERT OR IGNORE INTO rooms (hotel_id, name, room_type, default_price, capacity, hk_status, sort_order) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (hotel_id, rname, "Standart" if idx < 5 else "Lyuks", 350000, 3, "Toza", idx + 1),
                )
            for cat in seed.get("categories", []):
                cur.execute(
                    "INSERT OR IGNORE INTO categories (hotel_id, name, group_name) VALUES (?, ?, ?)",
                    (hotel_id, cat, infer_group(cat)),
                )
            for k in seed.get("kirimlar", []):
                cur.execute(
                    "INSERT OR REPLACE INTO kirimlar (hotel_id, date, rooms_json, total, paid, unpaid, payment_method, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'Naqd', ?)",
                    (hotel_id, k["date"], json.dumps(k.get("rooms", {}), ensure_ascii=False), int(k.get("total", 0)), int(k.get("paid", 0)), int(k.get("unpaid", 0)), now),
                )
            for c in seed.get("chiqimlar", []):
                d = c["date"]
                for cat, amt in (c.get("items") or {}).items():
                    if int(amt) > 0:
                        cur.execute("INSERT OR IGNORE INTO categories (hotel_id, name, group_name) VALUES (?, ?, ?)", (hotel_id, cat, infer_group(cat)))
                        cur.execute("INSERT OR REPLACE INTO chiqimlar (hotel_id, date, category, amount, note, created_at) VALUES (?, ?, ?, ?, '', ?)", (hotel_id, d, cat, int(amt), now))

        starter_modules = [
            ("staff", "Hasan aka", "Boshqaruvchi", "Faol", 4500000, "2026-11-01"),
            ("staff", "Lola xola", "Tozalash bo'limi", "Faol", 3000000, "2026-11-01"),
            ("staff", "Alisher", "Texnik xodim", "Faol", 3500000, "2026-11-01"),
            ("inventory", "Sovun va Shampun", "Ombor qoldig'i: 45 dona", "Yetarli", 45, "2026-11-30"),
            ("inventory", "Toza choyshab to'plami", "Ombor qoldig'i: 18 dona", "Yetarli", 18, "2026-11-30"),
            ("partners", "Booking.com", "Komissiya: 15%", "Faol", 15, "2026-11-01"),
            ("services", "Nonushta (1 kishi)", "Oshxona xizmati", "Faol", 45000, "2026-11-01"),
            ("services", "Aeroport Transfer", "Transport xizmati", "Faol", 150000, "2026-11-01"),
        ]
        for mod, title, sub, st, amt, dt in starter_modules:
            cur.execute(
                "INSERT INTO module_records (hotel_id, module, title, subtitle, status, amount, date, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (hotel_id, mod, title, sub, st, amt, dt, now),
            )

    conn.commit()
    conn.close()


def log_action(hotel_id, admin_username, action, target, details="", ip=""):
    conn = get_conn()
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO audit_logs (hotel_id, admin_username, action, target, details, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (hotel_id, admin_username, action, target, details, ip, now),
    )
    conn.commit()
    conn.close()


def check_rate_limit(key: str):
    conn = get_conn()
    row = conn.execute("SELECT failures, locked_until FROM login_attempts WHERE key = ?", (key,)).fetchone()
    conn.close()
    if row and row["locked_until"]:
        until = datetime.datetime.strptime(row["locked_until"], "%Y-%m-%d %H:%M:%S")
        if datetime.datetime.now() < until:
            mins = max(1, int((until - datetime.datetime.now()).total_seconds() // 60) + 1)
            return False, f"Juda ko'p xato urinish. {mins} daqiqadan keyin urinib ko'ring."
    return True, None


def record_login_failure(key: str):
    conn = get_conn()
    row = conn.execute("SELECT failures FROM login_attempts WHERE key = ?", (key,)).fetchone()
    fails = (row["failures"] if row else 0) + 1
    locked_until = ""
    if fails >= 5:
        locked_until = (datetime.datetime.now() + datetime.timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("INSERT OR REPLACE INTO login_attempts (key, failures, locked_until) VALUES (?, ?, ?)", (key, fails, locked_until))
    conn.commit()
    conn.close()


def clear_login_failure(key: str):
    conn = get_conn()
    conn.execute("DELETE FROM login_attempts WHERE key = ?", (key,))
    conn.commit()
    conn.close()


def verify_login(username, password, totp_code="", ip=""):
    rl_key = f"{username}:{ip}"
    allowed, msg = check_rate_limit(rl_key)
    if not allowed:
        return None, msg, False

    conn = get_conn()
    row = conn.execute(
        """
        SELECT a.id, a.hotel_id, a.username, a.password_hash, a.full_name, a.role, a.is_active,
               a.session_version, a.totp_secret, a.totp_enabled, h.name AS hotel_name, h.is_active AS hotel_active
        FROM admins a LEFT JOIN hotels h ON a.hotel_id = h.id
        WHERE a.username = ?
        """,
        (username,),
    ).fetchone()
    conn.close()

    if not row or not verify_password(password, row["password_hash"]):
        record_login_failure(rl_key)
        log_action(None, username or "unknown", "LOGIN_FAILED", "Xavfsizlik", "Noto'g'ri login/parol", ip)
        return None, "Login yoki parol noto'g'ri", False
    if not row["is_active"]:
        return None, "Siz tizimdan chiqarilgansiz (bloklangan)", False
    if row["role"] != "super_admin" and row["hotel_active"] == 0:
        return None, "Ushbu mehmonxona faoliyati to'xtatilgan", False

    if row["totp_enabled"]:
        if not totp_code:
            return None, "2FA (6 xonali Authenticator kodi) talab qilinadi", True
        if not verify_totp_code(row["totp_secret"], totp_code):
            record_login_failure(rl_key)
            log_action(row["hotel_id"], username, "2FA_FAILED", "Xavfsizlik", "Noto'g'ri 2FA kodi", ip)
            return None, "2FA kodi noto'g'ri", True

    clear_login_failure(rl_key)
    return {
        "id": row["id"],
        "hotel_id": row["hotel_id"],
        "hotel_name": row["hotel_name"] or "Barcha mehmonxonalar",
        "username": row["username"],
        "full_name": row["full_name"],
        "role": row["role"],
        "session_version": row["session_version"],
        "totp_enabled": bool(row["totp_enabled"]),
    }, None, False


def is_session_valid(user_id: int, session_version: int) -> bool:
    conn = get_conn()
    row = conn.execute("SELECT is_active, session_version FROM admins WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return bool(row and row["is_active"] == 1 and row["session_version"] == session_version)


def setup_2fa(admin_id: int):
    secret = generate_totp_secret()
    conn = get_conn()
    row = conn.execute("SELECT username FROM admins WHERE id = ?", (admin_id,)).fetchone()
    conn.execute("UPDATE admins SET totp_secret = ?, totp_enabled = 0 WHERE id = ?", (secret, admin_id))
    conn.commit()
    conn.close()
    uname = row["username"] if row else "admin"
    uri = f"otpauth://totp/MehmonxonaPro:{uname}?secret={secret}&issuer=MehmonxonaPro"
    return secret, uri


def enable_2fa(admin_id: int, code: str):
    conn = get_conn()
    row = conn.execute("SELECT totp_secret, username, hotel_id FROM admins WHERE id = ?", (admin_id,)).fetchone()
    if not row or not row["totp_secret"]:
        conn.close()
        return False, "Avval 2FA kalitini yarating"
    if not verify_totp_code(row["totp_secret"], code):
        conn.close()
        return False, "6 xonali kod noto'g'ri"
    conn.execute("UPDATE admins SET totp_enabled = 1 WHERE id = ?", (admin_id,))
    conn.commit()
    conn.close()
    log_action(row["hotel_id"], row["username"], "ENABLE_2FA", row["username"], "2FA yoqildi")
    return True, "Ikki bosqichli himoya (2FA) muvaffaqiyatli yoqildi!"


def change_admin_password(admin_id, old_pw, new_pw):
    ok, err = validate_password_strength(new_pw)
    if not ok:
        return False, err
    conn = get_conn()
    row = conn.execute("SELECT password_hash, username, hotel_id FROM admins WHERE id = ?", (admin_id,)).fetchone()
    if not row or not verify_password(old_pw, row["password_hash"]):
        conn.close()
        return False, "Joriy parol noto'g'ri"
    conn.execute("UPDATE admins SET password_hash = ?, session_version = session_version + 1 WHERE id = ?", (hash_password(new_pw), admin_id))
    conn.commit()
    conn.close()
    log_action(row["hotel_id"], row["username"], "CHANGE_PASSWORD", row["username"], "Parol yangilandi")
    return True, "Parol yangilandi! Barcha eski sessiyalar yopildi."


def create_hotel_request(hotel_name, city, owner_name, phone):
    conn = get_conn()
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO hotel_requests (hotel_name, city, owner_name, phone, status, created_at) VALUES (?, ?, ?, ?, 'Kutilmoqda', ?)",
        (hotel_name, city, owner_name, phone, now),
    )
    conn.commit()
    conn.close()


def list_hotel_requests():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM hotel_requests ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_request_status(req_id, status):
    conn = get_conn()
    conn.execute("UPDATE hotel_requests SET status = ? WHERE id = ?", (status, req_id))
    conn.commit()
    conn.close()


def list_hotels_summary():
    conn = get_conn()
    rows = conn.execute("SELECT id, name, city, opening_balance, is_active, created_at FROM hotels ORDER BY id ASC").fetchall()
    result = []
    for h in rows:
        hid = h["id"]
        k_sum = conn.execute("SELECT COALESCE(SUM(total), 0), COALESCE(SUM(paid), 0), COALESCE(SUM(unpaid), 0), COUNT(*) FROM kirimlar WHERE hotel_id = ?", (hid,)).fetchone()
        c_sum = conn.execute("SELECT COALESCE(SUM(amount), 0) FROM chiqimlar WHERE hotel_id = ?", (hid,)).fetchone()[0]
        r_cnt = conn.execute("SELECT COUNT(*) FROM rooms WHERE hotel_id = ?", (hid,)).fetchone()[0]
        a_cnt = conn.execute("SELECT COUNT(*) FROM admins WHERE hotel_id = ? AND is_active = 1", (hid,)).fetchone()[0]
        result.append({
            "id": hid, "name": h["name"], "city": h["city"],
            "opening_balance": h["opening_balance"], "is_active": bool(h["is_active"]),
            "created_at": h["created_at"], "total_kirim": k_sum[0], "total_paid": k_sum[1],
            "total_unpaid": k_sum[2], "days_count": k_sum[3], "total_chiqim": c_sum,
            "cash_balance": h["opening_balance"] + k_sum[1] - c_sum,
            "rooms_count": r_cnt, "admins_count": a_cnt,
        })
    conn.close()
    return result


def create_hotel(name, city, opening_balance=0, super_user="superadmin"):
    conn = get_conn()
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO hotels (name, city, opening_balance, is_active, created_at) VALUES (?, ?, ?, 1, ?)",
        (name, city, int(opening_balance), now),
    )
    hid = cur.lastrowid
    conn.commit()
    conn.close()
    log_action(hid, super_user, "CREATE_HOTEL", name, f"Shahar: {city}")
    return hid


def list_all_admins(hotel_id=None):
    conn = get_conn()
    if hotel_id is not None:
        rows = conn.execute(
            "SELECT a.id, a.hotel_id, a.username, a.full_name, a.role, a.is_active, a.totp_enabled, a.created_at, h.name AS hotel_name FROM admins a LEFT JOIN hotels h ON a.hotel_id = h.id WHERE a.hotel_id = ? ORDER BY a.id ASC",
            (hotel_id,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT a.id, a.hotel_id, a.username, a.full_name, a.role, a.is_active, a.totp_enabled, a.created_at, h.name AS hotel_name FROM admins a LEFT JOIN hotels h ON a.hotel_id = h.id ORDER BY a.id ASC"
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def create_admin(hotel_id, username, password, full_name, role="hotel_admin", creator="superadmin"):
    ok, err = validate_password_strength(password)
    if not ok:
        raise ValueError(err)
    conn = get_conn()
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO admins (hotel_id, username, password_hash, full_name, role, is_active, session_version, created_at) VALUES (?, ?, ?, ?, ?, 1, 1, ?)",
        (hotel_id, username, hash_password(password), full_name, role, now),
    )
    conn.commit()
    conn.close()
    log_action(hotel_id, creator, "CREATE_ADMIN", username, f"Ism: {full_name}")


def kick_or_toggle_admin(admin_id, action="kick", super_user="superadmin"):
    conn = get_conn()
    row = conn.execute("SELECT username, role, hotel_id FROM admins WHERE id = ?", (admin_id,)).fetchone()
    if not row:
        conn.close()
        return False, "Admin topilmadi"
    if row["role"] == "super_admin":
        conn.close()
        return False, "Asosiy Super Adminni o'chirib bo'lmaydi"
    if action == "delete":
        conn.execute("DELETE FROM admins WHERE id = ?", (admin_id,))
        msg = "Admin butunlay o'chirildi"
    elif action == "activate":
        conn.execute("UPDATE admins SET is_active = 1 WHERE id = ?", (admin_id,))
        msg = "Admin qayta faollashtirildi"
    else:
        # Increment session_version so active sessions are terminated IMMEDIATELY!
        conn.execute("UPDATE admins SET is_active = 0, session_version = session_version + 1 WHERE id = ?", (admin_id,))
        msg = "Admin darhol tizimdan chiqarildi (barcha sessiyalari yopildi)"
    conn.commit()
    conn.close()
    log_action(row["hotel_id"], super_user, "ADMIN_" + action.upper(), row["username"], msg)
    return True, msg


def get_hotel_state(hotel_id: int):
    conn = get_conn()
    cur = conn.cursor()
    h = cur.execute("SELECT id, name, city, opening_balance FROM hotels WHERE id = ?", (hotel_id,)).fetchone()
    if not h:
        conn.close()
        return None

    rooms_rows = cur.execute(
        "SELECT name, room_type, default_price, capacity, hk_status FROM rooms WHERE hotel_id = ? ORDER BY sort_order ASC, id ASC",
        (hotel_id,),
    ).fetchall()
    rooms = [r["name"] for r in rooms_rows]
    room_meta = {
        r["name"]: {
            "room_type": r["room_type"], "default_price": r["default_price"],
            "capacity": r["capacity"], "hk_status": r["hk_status"],
        }
        for r in rooms_rows
    }
    cat_rows = cur.execute("SELECT name, group_name FROM categories WHERE hotel_id = ? ORDER BY name ASC", (hotel_id,)).fetchall()
    categories = [c["name"] for c in cat_rows]
    category_groups = {c["name"]: c["group_name"] for c in cat_rows}

    kirim_rows = cur.execute("SELECT date, rooms_json, total, paid, unpaid, payment_method FROM kirimlar WHERE hotel_id = ? ORDER BY date ASC", (hotel_id,)).fetchall()
    kirimlar = [
        {"date": r["date"], "rooms": json.loads(r["rooms_json"]), "total": r["total"], "paid": r["paid"], "unpaid": r["unpaid"], "payment_method": r["payment_method"]}
        for r in kirim_rows
    ]

    chiqim_rows = cur.execute("SELECT date, category, amount, note FROM chiqimlar WHERE hotel_id = ? ORDER BY date ASC, id ASC", (hotel_id,)).fetchall()
    chiqim_map = {}
    for r in chiqim_rows:
        d = r["date"]
        if d not in chiqim_map:
            chiqim_map[d] = {"date": d, "items": {}, "total": 0}
        chiqim_map[d]["items"][r["category"]] = r["amount"]
        chiqim_map[d]["total"] += r["amount"]
    chiqimlar = sorted(chiqim_map.values(), key=lambda x: x["date"])

    mod_rows = cur.execute("SELECT id, module, title, subtitle, status, amount, date, created_at FROM module_records WHERE hotel_id = ? ORDER BY id DESC", (hotel_id,)).fetchall()
    modules = {}
    for r in mod_rows:
        modules.setdefault(r["module"], []).append(dict(r))

    audit_logs = [
        dict(r)
        for r in cur.execute(
            "SELECT id, admin_username, action, target, details, ip_address, created_at FROM audit_logs WHERE hotel_id = ? OR hotel_id IS NULL ORDER BY id DESC LIMIT 80",
            (hotel_id,),
        ).fetchall()
    ]
    conn.close()
    return {
        "hotel": {"id": h["id"], "name": h["name"], "city": h["city"]},
        "openingBalance": h["opening_balance"], "rooms": rooms, "roomMeta": room_meta,
        "categories": categories, "categoryGroups": category_groups,
        "kirimlar": kirimlar, "chiqimlar": chiqimlar, "modules": modules, "auditLogs": audit_logs,
    }


def add_module_record(hotel_id, module, title, subtitle="", status="Faol", amount=0, date="", admin_user="admin"):
    conn = get_conn()
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO module_records (hotel_id, module, title, subtitle, status, amount, date, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (hotel_id, module, title, subtitle, status, max(0, int(amount or 0)), date or now[:10], now),
    )
    conn.commit()
    conn.close()
    log_action(hotel_id, admin_user, "ADD_" + module.upper(), title, subtitle)


def update_module_status(hotel_id, record_id, status, admin_user="admin"):
    conn = get_conn()
    conn.execute("UPDATE module_records SET status = ? WHERE id = ? AND hotel_id = ?", (status, record_id, hotel_id))
    conn.commit()
    conn.close()
    log_action(hotel_id, admin_user, "UPDATE_STATUS", f"#{record_id}", status)


def delete_module_record(hotel_id, record_id, admin_user="admin"):
    conn = get_conn()
    conn.execute("DELETE FROM module_records WHERE id = ? AND hotel_id = ?", (record_id, hotel_id))
    conn.commit()
    conn.close()
    log_action(hotel_id, admin_user, "DELETE_RECORD", f"#{record_id}", "O'chirildi")


def update_room_hk(hotel_id, room_name, hk_status, admin_user="admin"):
    conn = get_conn()
    conn.execute("UPDATE rooms SET hk_status = ? WHERE hotel_id = ? AND name = ?", (hk_status, hotel_id, room_name))
    conn.commit()
    conn.close()
    log_action(hotel_id, admin_user, "HOUSEKEEPING", room_name, hk_status)


def upsert_kirim(hotel_id, date_str, rooms_dict, paid=None, payment_method="Naqd", admin_user="admin"):
    total = 0
    clean_rooms = {}
    for rname, info in (rooms_dict or {}).items():
        g = max(0, int(info.get("guests", 0) or 0))
        p = max(0, int(info.get("price", 0) or 0))
        if g > 0 or p > 0:
            clean_rooms[rname] = {"guests": g, "price": p}
            total += p
    paid_val = total if paid is None or paid == "" else max(0, int(paid))
    unpaid_val = max(0, total - paid_val)
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_conn()
    conn.execute(
        "INSERT OR REPLACE INTO kirimlar (hotel_id, date, rooms_json, total, paid, unpaid, payment_method, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (hotel_id, date_str, json.dumps(clean_rooms, ensure_ascii=False), total, paid_val, unpaid_val, payment_method, now),
    )
    conn.commit()
    conn.close()
    log_action(hotel_id, admin_user, "SAVE_KIRIM", date_str, f"Hammasi: {total:,}")


def pay_kirim_debt(hotel_id, date_str, admin_user="admin"):
    conn = get_conn()
    conn.execute("UPDATE kirimlar SET paid = total, unpaid = 0 WHERE hotel_id = ? AND date = ?", (hotel_id, date_str))
    conn.commit()
    conn.close()
    log_action(hotel_id, admin_user, "PAY_DEBT", date_str, "Qarz yopildi")


def upsert_chiqim(hotel_id, date_str, category, amount, note="", old_date=None, old_category=None, admin_user="admin"):
    amt = max(0, int(amount))
    conn = get_conn()
    cur = conn.cursor()
    if old_date and old_category:
        cur.execute("DELETE FROM chiqimlar WHERE hotel_id = ? AND date = ? AND category = ?", (hotel_id, old_date, old_category))
    cur.execute("INSERT OR IGNORE INTO categories (hotel_id, name, group_name) VALUES (?, ?, ?)", (hotel_id, category, infer_group(category)))
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cur.execute(
        "INSERT OR REPLACE INTO chiqimlar (hotel_id, date, category, amount, note, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (hotel_id, date_str, category, amt, note or "", now),
    )
    conn.commit()
    conn.close()
    log_action(hotel_id, admin_user, "SAVE_CHIQIM", f"{date_str} / {category}", f"{amt:,} so'm")


def delete_chiqim(hotel_id, date_str, category, admin_user="admin"):
    conn = get_conn()
    conn.execute("DELETE FROM chiqimlar WHERE hotel_id = ? AND date = ? AND category = ?", (hotel_id, date_str, category))
    conn.commit()
    conn.close()
    log_action(hotel_id, admin_user, "DELETE_CHIQIM", f"{date_str} / {category}", "O'chirildi")


def set_opening_balance(hotel_id, val, admin_user="admin"):
    conn = get_conn()
    conn.execute("UPDATE hotels SET opening_balance = ? WHERE id = ?", (int(val), hotel_id))
    conn.commit()
    conn.close()
    log_action(hotel_id, admin_user, "UPDATE_BALANCE", f"Hotel #{hotel_id}", f"{int(val):,} so'm")


def add_room(hotel_id, name, room_type="Standart", default_price=350000, capacity=3, admin_user="admin"):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT COALESCE(MAX(sort_order), 0) + 1 FROM rooms WHERE hotel_id = ?", (hotel_id,))
    next_order = cur.fetchone()[0]
    cur.execute(
        "INSERT OR IGNORE INTO rooms (hotel_id, name, room_type, default_price, capacity, hk_status, sort_order) VALUES (?, ?, ?, ?, ?, 'Toza', ?)",
        (hotel_id, name, room_type, max(0, int(default_price)), max(1, int(capacity)), next_order),
    )
    conn.commit()
    conn.close()
    log_action(hotel_id, admin_user, "ADD_ROOM", name, f"{room_type}, {default_price:,}")


def remove_room(hotel_id, name, admin_user="admin"):
    conn = get_conn()
    conn.execute("DELETE FROM rooms WHERE hotel_id = ? AND name = ?", (hotel_id, name))
    conn.commit()
    conn.close()
    log_action(hotel_id, admin_user, "REMOVE_ROOM", name, "O'chirildi")


def import_excel_file(hotel_id, filepath, admin_user="admin"):
    wb = openpyxl.load_workbook(filepath, data_only=True)
    ws = wb.active
    headers = [str(ws.cell(1, c).value or "").strip() for c in range(1, ws.max_column + 1)]
    kind = "kirim" if any("xona" in h.lower() for h in headers) else "chiqim"
    imported_count = 0
    if kind == "kirim":
        room_cols = []
        for idx, h in enumerate(headers):
            if "xona" in h.lower():
                room_cols.append((idx + 1, h))
                add_room(hotel_id, h, admin_user=admin_user)
        for r in range(2, ws.max_row + 1):
            dt = ws.cell(r, 1).value
            if not isinstance(dt, datetime.datetime):
                continue
            date_str = dt.strftime("%Y-%m-%d")
            rooms_dict = {}
            for col_idx, rname in room_cols:
                g = ws.cell(r, col_idx).value or 0
                p = ws.cell(r, col_idx + 1).value or 0
                if g or p:
                    rooms_dict[rname] = {"guests": int(g), "price": int(p)}
            paid_col = next((i + 1 for i, h in enumerate(headers) if h.lower() == "tolangan"), None)
            paid_val = ws.cell(r, paid_col).value if paid_col else None
            upsert_kirim(hotel_id, date_str, rooms_dict, paid_val, admin_user=admin_user)
            imported_count += 1
    else:
        cat_cols = [(idx + 1, h) for idx, h in enumerate(headers[1:], start=1) if h and h.lower() != "hammasi"]
        for r in range(2, ws.max_row + 1):
            dt = ws.cell(r, 1).value
            if not isinstance(dt, datetime.datetime):
                continue
            date_str = dt.strftime("%Y-%m-%d")
            for col_idx, cat_name in cat_cols:
                val = ws.cell(r, col_idx).value
                if isinstance(val, (int, float)) and val > 0:
                    upsert_chiqim(hotel_id, date_str, cat_name, int(val), admin_user=admin_user)
                    imported_count += 1
    log_action(hotel_id, admin_user, "IMPORT_EXCEL", kind, f"{imported_count} ta yozuv")
    return kind, imported_count


def export_to_excel(hotel_id, out_path):
    state = get_hotel_state(hotel_id)
    wb = openpyxl.Workbook()
    ws_k = wb.active
    ws_k.title = "Kirimlar"
    rooms = state["rooms"]
    k_headers = ["Sana"]
    for r in rooms:
        k_headers.extend([r, "Narxi"])
    k_headers.extend(["Hammasi", "Tolangan", "Tolanmagan"])
    ws_k.append(k_headers)
    for k in state["kirimlar"]:
        row = [k["date"]]
        for r in rooms:
            info = k["rooms"].get(r, {})
            row.extend([info.get("guests", 0) or None, info.get("price", 0) or None])
        row.extend([k["total"], k["paid"], k["unpaid"]])
        ws_k.append(row)

    ws_c = wb.create_sheet("Chiqimlar")
    cats = state["categories"]
    ws_c.append(["Sana"] + cats + ["Hammasi"])
    for c in state["chiqimlar"]:
        row = [c["date"]]
        for cat in cats:
            row.append(c["items"].get(cat) or None)
        row.append(c["total"])
        ws_c.append(row)
    wb.save(out_path)
    return out_path
