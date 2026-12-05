# -*- coding: utf-8 -*-
"""
NovaX — phone-login earning platform (mirror-style build of global-top-x1.com)
Fast, self-contained: Python + Flask + SQLite. Runs on PC and Android (Termux).

Run:  python app.py  ->  http://<your-ip>:8000
"""
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime
from functools import wraps

from flask import (Flask, Response, g, jsonify, redirect, render_template,
                   request, send_from_directory, session, url_for)

from countries import COUNTRIES, flag_emoji
from database import DB_PATH, connect, get_setting, init_db, txn

# ----------------------------------------------------------------------------
# Config
# ----------------------------------------------------------------------------
APP_NAME   = "NovaX"
PORT       = int(os.environ.get("PORT", 8000))
ADMIN_PHONE = os.environ.get("ADMIN_PHONE", "")   # digits only, e.g. 8801712345678

init_db()  # safe: creates tables + default data on first run

app = Flask(__name__, static_folder="static", template_folder="templates")
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 31536000  # static assets cached 1 year (ETag/304 still works)
app.config["JSON_SORT_KEYS"] = False
app.json.compact = True

# Persist a random secret key so login sessions survive restarts.
_secret_file = os.path.join(os.path.dirname(DB_PATH), "secret.key")
if os.path.exists(_secret_file):
    app.secret_key = open(_secret_file, "rb").read()
else:
    app.secret_key = secrets.token_bytes(32)
    open(_secret_file, "wb").write(app.secret_key)

# ----------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------
_iso = {c[0]: c for c in COUNTRIES}
_login_fails: dict = {}          # {phone: [fail_count, locked_until]}


def db():
    if "db" not in g:
        g.db = connect()
    return g.db


@app.teardown_appcontext
def _close_db(_exc):
    con = g.pop("db", None)
    if con is not None:
        con.close()


def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    return db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not current_user():
            if _wants_json():
                return jsonify(ok=False, msg="Please log in first.", redirect=url_for("login")), 401
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        u = current_user()
        if not u or not u["is_admin"]:
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper


def _wants_json() -> bool:
    return (request.headers.get("X-Requested-With") == "fetch"
            or "application/json" in (request.headers.get("Accept") or ""))


def _csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def csrf_protect():
    if request.method == "POST":
        tok = request.form.get("_token", "") or request.headers.get("X-CSRF-Token", "")
        if not tok or not hmac.compare_digest(tok, session.get("csrf", "")):
            if _wants_json():
                return jsonify(ok=False, msg="Session expired — please reload the page."), 400
            return "Session expired — go back and reload the page.", 400


def hash_password(pwd: str) -> str:
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pwd.encode(), salt.encode(), 120_000).hex()
    return f"{salt}${h}"


def verify_password(pwd: str, stored: str) -> bool:
    try:
        salt, h = stored.split("$", 1)
    except ValueError:
        return False
    test = hashlib.pbkdf2_hmac("sha256", pwd.encode(), salt.encode(), 120_000).hex()
    return hmac.compare_digest(test, h)


def clean_phone(country_code: str, phone: str) -> str:
    """Return full international digits e.g. 8801712345678, or ''."""
    cc = re.sub(r"\D", "", country_code or "")
    ph = re.sub(r"\D", "", phone or "")
    if not (2 <= len(cc) <= 5):
        return ""
    if ph.startswith(cc):                       # user typed full number
        ph = ph[len(cc):]
    if not (5 <= len(ph) <= 14):
        return ""
    return cc + ph


def make_referral_code() -> str:
    while True:
        code = "NX" + secrets.token_hex(3).upper()
        if not db().execute("SELECT 1 FROM users WHERE referral_code=?", (code,)).fetchone():
            return code


# ----------------------------------------------------------------------------
# Template filters + globals
# ----------------------------------------------------------------------------
@app.template_filter("money")
def _f_money(v):
    cur = get_setting(db(), "currency", "৳")
    try:
        return f"{cur}{float(v):,.2f}"
    except (TypeError, ValueError):
        return f"{cur}0.00"


@app.template_filter("dt")
def _f_dt(ts):
    if not ts:
        return "—"
    return datetime.fromtimestamp(int(ts)).strftime("%d %b %Y, %I:%M %p")


@app.template_filter("donly")
def _f_donly(ts):
    if not ts:
        return "—"
    return datetime.fromtimestamp(int(ts)).strftime("%d %b %Y")


@app.context_processor
def _ctx():
    return {
        "APP": APP_NAME,
        "flag": flag_emoji,
        "csrf_token": _csrf_token,
        "user": current_user(),
        "app_name": lambda: get_setting(db(), "app_name", APP_NAME),
        "setting": lambda k, d="": get_setting(db(), k, d),
    }


# ----------------------------------------------------------------------------
# Performance middleware: gzip + security headers
# ----------------------------------------------------------------------------
@app.after_request
def _tune(resp: Response):
    if (resp.status_code == 200 and not resp.direct_passthrough
            and "gzip" in (request.headers.get("Accept-Encoding") or "")):
        ctype = resp.headers.get("Content-Type", "")
        if any(x in ctype for x in ("text/", "application/json", "image/svg")):
            data = resp.get_data()
            if len(data) > 180:
                resp.set_data(gzip.compress(data, 6))
                resp.headers["Content-Encoding"] = "gzip"
                resp.headers["Content-Length"] = str(len(resp.get_data()))
                resp.headers.add("Vary", "Accept-Encoding")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


# ----------------------------------------------------------------------------
# Auth pages
# ----------------------------------------------------------------------------
def _country_json() -> str:
    return json.dumps(
        [{"iso": i, "n": n, "d": d, "f": flag_emoji(i)} for i, n, d in COUNTRIES],
        ensure_ascii=False, separators=(",", ":"),
    )


@app.route("/")
def index():
    return redirect(url_for("dashboard") if current_user() else url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        cc = request.form.get("country_code", "")
        phone = clean_phone(cc, request.form.get("phone", ""))
        pwd = request.form.get("password", "")
        fails, locked_until = _login_fails.get(phone, (0, 0))
        if locked_until > time.time():
            wait = int(locked_until - time.time())
            msg = f"Too many attempts — try again after {wait}s."
            return (jsonify(ok=False, msg=msg), 429) if _wants_json() else (msg, 429)
        user = db().execute("SELECT * FROM users WHERE phone=?", (phone,)).fetchone() if phone else None
        if user and verify_password(pwd, user["password_hash"]):
            session.clear()
            session["uid"] = user["id"]
            session.permanent = bool(request.form.get("remember"))
            _login_fails.pop(phone, None)
            db().execute("UPDATE users SET last_login=? WHERE id=?", (int(time.time()), user["id"]))
            db().commit()
            if _wants_json():
                return jsonify(ok=True, redirect=url_for("dashboard"))
            return redirect(url_for("dashboard"))
        n, _ = _login_fails.get(phone, (0, 0))
        _login_fails[phone] = (n + 1, time.time() + 300 if n + 1 >= 5 else 0)
        msg = "Wrong phone number or password."
        if _wants_json():
            return jsonify(ok=False, msg=msg), 401
        return render_template("login.html", error=msg, countries_json=_country_json())
    return render_template("login.html", error=None, countries_json=_country_json())


@app.route("/register", methods=["GET", "POST"])
def register():
    ref = (request.form.get("ref_by") or request.args.get("ref") or session.get("ref_by") or "").strip().upper()
    if request.method == "POST":
        iso = request.form.get("country_iso", "")
        cc = request.form.get("country_code", "")
        phone = clean_phone(cc, request.form.get("phone", ""))
        pwd, pwd2 = request.form.get("password", ""), request.form.get("confirm_password", "")

        def fail(msg):
            if _wants_json():
                return jsonify(ok=False, msg=msg), 400
            return render_template("register.html", error=msg, ref=ref, countries_json=_country_json())

        if iso not in _iso or not phone:
            return fail("Please select your country and enter a valid phone number.")
        if len(pwd) < 6:
            return fail("Password must be at least 6 characters.")
        if pwd != pwd2:
            return fail("Passwords do not match.")
        if not request.form.get("terms"):
            return fail("You must agree to the Terms & Privacy Policy.")
        con = db()
        if con.execute("SELECT 1 FROM users WHERE phone=?", (phone,)).fetchone():
            return fail("This phone number is already registered — please log in.")

        referrer = con.execute("SELECT id FROM users WHERE referral_code=?", (ref,)).fetchone() if ref else None
        cur = con.execute(
            "INSERT INTO users (country_iso, country_code, phone, password_hash, referral_code,"
            " referred_by, is_admin, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (iso, re.sub(r"\D", "", cc), phone, hash_password(pwd), make_referral_code(),
             referrer["id"] if referrer else None,
             1 if (phone == ADMIN_PHONE or con.execute("SELECT COUNT(*) c FROM users").fetchone()["c"] == 0) else 0,
             int(time.time())),
        )
        uid = cur.lastrowid
        bonus = float(get_setting(con, "signup_bonus", "0") or 0)
        if bonus > 0:
            con.execute("UPDATE users SET balance=balance+?, total_earned=total_earned+? WHERE id=?",
                        (bonus, bonus, uid))
            txn(con, uid, "signup", bonus, note="Welcome bonus")
        if referrer:
            rb = float(get_setting(con, "referral_bonus", "0") or 0)
            if rb > 0:
                con.execute("UPDATE users SET balance=balance+?, total_earned=total_earned+? WHERE id=?",
                            (rb, rb, referrer["id"]))
                txn(con, referrer["id"], "referral", rb, note="Referral bonus")
        con.commit()
        session.clear()
        session["uid"] = uid
        session.pop("ref_by", None)
        if _wants_json():
            return jsonify(ok=True, redirect=url_for("dashboard"))
        return redirect(url_for("dashboard"))
    return render_template("register.html", error=None, ref=ref, countries_json=_country_json())


@app.route("/r/<code>")
def invite_landing(code):
    session["ref_by"] = code.strip().upper()
    return redirect(url_for("register", ref=code.strip().upper()))


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ----------------------------------------------------------------------------
# Dashboard / Tasks / VIP / Invite / Wallet / Profile
# ----------------------------------------------------------------------------
NAV = [("dashboard", "Home"), ("tasks", "Tasks"), ("vip", "VIP"), ("wallet", "Wallet"), ("invite", "Invite")]


def _render(page, **kw):
    return render_template(page + ".html", nav=NAV, **kw)


@app.route("/dashboard")
@login_required
def dashboard():
    u = current_user()
    con = db()
    today = datetime.now().strftime("%Y-%m-%d")
    today_earn = con.execute(
        "SELECT COALESCE(SUM(amount),0) s FROM txns WHERE user_id=? AND status='approved'"
        " AND type IN ('task','vip_claim','referral','signup') AND created_at>=?",
        (u["id"], int(time.mktime(time.strptime(today, "%Y-%m-%d")))),
    ).fetchone()["s"]
    team = con.execute("SELECT COUNT(*) c FROM users WHERE referred_by=?", (u["id"],)).fetchone()["c"]
    vip = con.execute("SELECT * FROM user_vips WHERE user_id=? AND active=1"
                      " AND created_at+days*86400 > ? ORDER BY id DESC LIMIT 1",
                      (u["id"], int(time.time()))).fetchone()
    recent = con.execute("SELECT * FROM txns WHERE user_id=? ORDER BY id DESC LIMIT 5", (u["id"],)).fetchall()
    return _render("dashboard", today_earn=today_earn, team=team, vip=vip, recent=recent)


@app.route("/tasks")
@login_required
def tasks():
    u = current_user()
    today = datetime.now().strftime("%Y-%m-%d")
    rows = db().execute(
        "SELECT t.*, (SELECT COUNT(*) FROM task_logs l WHERE l.user_id=? AND l.task_id=t.id"
        " AND l.day=?) done FROM tasks t WHERE t.active=1 ORDER BY t.id",
        (u["id"], today),
    ).fetchall()
    return _render("tasks", items=rows)


@app.route("/tasks/claim", methods=["POST"])
@login_required
def tasks_claim():
    u, con = current_user(), db()
    task = con.execute("SELECT * FROM tasks WHERE id=? AND active=1", (request.form.get("task_id"),)).fetchone()
    today = datetime.now().strftime("%Y-%m-%d")
    if not task:
        out = "Task not found."
    elif con.execute("SELECT 1 FROM task_logs WHERE user_id=? AND task_id=? AND day=?",
                     (u["id"], task["id"], today)).fetchone():
        out = "You already completed this task today."
    else:
        con.execute("INSERT INTO task_logs (user_id, task_id, reward, day, created_at) VALUES (?,?,?,?,?)",
                    (u["id"], task["id"], task["reward"], today, int(time.time())))
        con.execute("UPDATE users SET balance=balance+?, total_earned=total_earned+? WHERE id=?",
                    (task["reward"], task["reward"], u["id"]))
        txn(con, u["id"], "task", task["reward"], note=task["title"])
        con.commit()
        out = f"🎉 +{task['reward']:,.2f} added to your balance!"
    if _wants_json():
        return jsonify(ok="🎉" in out, msg=out, balance=con.execute(
            "SELECT balance FROM users WHERE id=?", (u["id"],)).fetchone()["balance"])
    from flask import flash
    flash(out, "ok" if "🎉" in out else "err")
    return redirect(url_for("tasks"))


@app.route("/vip")
@login_required
def vip():
    u = current_user()
    rows = db().execute("SELECT * FROM vips WHERE active=1 ORDER BY price").fetchall()
    mine = db().execute("SELECT * FROM user_vips WHERE user_id=? AND active=1"
                        " AND created_at+days*86400 > ? ORDER BY id DESC",
                        (u["id"], int(time.time()))).fetchall()
    return _render("vip", items=rows, mine=mine)


@app.route("/vip/buy", methods=["POST"])
@login_required
def vip_buy():
    u, con = current_user(), db()
    v = con.execute("SELECT * FROM vips WHERE id=? AND active=1", (request.form.get("vip_id"),)).fetchone()
    if not v:
        msg = "Package not found."
    elif u["balance"] < v["price"]:
        msg = "Not enough balance — please deposit first."
    else:
        con.execute("UPDATE users SET balance=balance-? WHERE id=?", (v["price"], u["id"]))
        con.execute("INSERT INTO user_vips (user_id, vip_id, name, price, daily, days, created_at)"
                    " VALUES (?,?,?,?,?,?,?)",
                    (u["id"], v["id"], v["name"], v["price"], v["daily"], v["days"], int(time.time())))
        txn(con, u["id"], "vip_buy", -v["price"], note=f"VIP {v['name']} purchase")
        con.commit()
        msg = f"🎉 VIP {v['name']} activated!"
    if _wants_json():
        return jsonify(ok=msg.startswith("🎉"), msg=msg)
    from flask import flash
    flash(msg, "ok" if msg.startswith("🎉") else "err")
    return redirect(url_for("vip"))


@app.route("/vip/claim", methods=["POST"])
@login_required
def vip_claim():
    u, con = current_user(), db()
    now = int(time.time())
    v = con.execute("SELECT * FROM user_vips WHERE id=? AND user_id=? AND active=1",
                    (request.form.get("uv_id"), u["id"])).fetchone()
    if not v or v["created_at"] + v["days"] * 86400 <= now:
        return jsonify(ok=False, msg="This VIP package has expired.")
    if v["last_claim"] + 86400 > now:
        left = v["last_claim"] + 86400 - now
        h, m = left // 3600, (left % 3600) // 60
        return jsonify(ok=False, msg=f"Next reward in {h}h {m}m.")
    con.execute("UPDATE user_vips SET last_claim=? WHERE id=?", (now, v["id"]))
    con.execute("UPDATE users SET balance=balance+?, total_earned=total_earned+? WHERE id=?",
                (v["daily"], v["daily"], u["id"]))
    txn(con, u["id"], "vip_claim", v["daily"], note=f"VIP {v['name']} daily reward")
    con.commit()
    return jsonify(ok=True, msg=f"🎉 +{v['daily']:,.2f} claimed!", balance=con.execute(
        "SELECT balance FROM users WHERE id=?", (u["id"],)).fetchone()["balance"])


@app.route("/invite")
@login_required
def invite():
    u = current_user()
    con = db()
    team = con.execute("SELECT COUNT(*) c FROM users WHERE referred_by=?", (u["id"],)).fetchone()["c"]
    earned = con.execute("SELECT COALESCE(SUM(amount),0) s FROM txns WHERE user_id=? AND type='referral'",
                         (u["id"],)).fetchone()["s"]
    members = con.execute("SELECT phone, created_at FROM users WHERE referred_by=? ORDER BY id DESC LIMIT 30",
                          (u["id"],)).fetchall()
    return _render("invite", team=team, earned=earned, members=members)


@app.route("/wallet")
@login_required
def wallet():
    u = current_user()
    rows = db().execute("SELECT * FROM txns WHERE user_id=? ORDER BY id DESC LIMIT 25", (u["id"],)).fetchall()
    return _render("wallet", items=rows)


@app.route("/wallet/deposit", methods=["POST"])
@login_required
def wallet_deposit():
    u, con = current_user(), db()
    amount = request.form.get("amount", "0")
    method = request.form.get("method", "")
    sender = request.form.get("sender", "").strip()
    txid = request.form.get("txid", "").strip()
    mn = float(get_setting(con, "min_deposit", "100") or 100)
    ok, msg = False, ""
    try:
        amount = float(amount)
    except ValueError:
        msg = "Enter a valid amount."
    if not msg:
        if amount < mn:
            msg = f"Minimum deposit is {mn:,.0f}."
        elif method not in ("bKash", "Nagad", "USDT"):
            msg = "Choose a payment method."
        elif not sender or not txid:
            msg = "Enter your sending account and transaction ID."
        else:
            txn(con, u["id"], "deposit", amount, status="pending", method=method,
                account=sender, note=txid)
            con.commit()
            ok, msg = True, "✅ Deposit submitted! It will be approved after verification."
    if _wants_json():
        return jsonify(ok=ok, msg=msg)
    from flask import flash
    flash(msg, "ok" if ok else "err")
    return redirect(url_for("wallet"))


@app.route("/wallet/withdraw", methods=["POST"])
@login_required
def wallet_withdraw():
    u, con = current_user(), db()
    mn = float(get_setting(con, "min_withdraw", "500") or 500)
    ok, msg = False, ""
    try:
        amount = float(request.form.get("amount", "0"))
    except ValueError:
        return jsonify(ok=False, msg="Enter a valid amount.")
    method = request.form.get("method", "")
    account = request.form.get("account", "").strip()
    if amount < mn:
        msg = f"Minimum withdraw is {mn:,.0f}."
    elif amount > u["balance"]:
        msg = "Amount exceeds your balance."
    elif method not in ("bKash", "Nagad", "USDT") or not account:
        msg = "Choose method and enter your receiving account."
    else:
        con.execute("UPDATE users SET balance=balance-? WHERE id=?", (amount, u["id"]))
        txn(con, u["id"], "withdraw", amount, status="pending", method=method, account=account)
        con.commit()
        ok, msg = True, "✅ Withdraw request submitted! Balance deducted until review."
    if _wants_json():
        return jsonify(ok=ok, msg=msg, balance=con.execute(
            "SELECT balance FROM users WHERE id=?", (u["id"],)).fetchone()["balance"])
    from flask import flash
    flash(msg, "ok" if ok else "err")
    return redirect(url_for("wallet"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    u = current_user()
    con = db()
    if request.method == "POST":
        old, new, new2 = (request.form.get("old_password", ""),
                          request.form.get("password", ""), request.form.get("confirm_password", ""))
        ok = verify_password(old, u["password_hash"])
        if not ok:
            msg = "Current password is wrong."
        elif len(new) < 6:
            msg = "New password must be at least 6 characters."
        elif new != new2:
            msg = "New passwords do not match."
        else:
            con.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(new), u["id"]))
            con.commit()
            msg = "Password changed successfully."
            if _wants_json():
                return jsonify(ok=True, msg=msg)
            from flask import flash
            flash(msg, "ok")
            return redirect(url_for("profile"))
        if _wants_json():
            return jsonify(ok=False, msg=msg)
        from flask import flash
        flash(msg, "err")
        return redirect(url_for("profile"))
    joined = u["created_at"]
    return _render("profile", joined=joined)


# ----------------------------------------------------------------------------
# Admin
# ----------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin():
    con = db()
    s = {
        "users": con.execute("SELECT COUNT(*) c FROM users").fetchone()["c"],
        "dep_pending": con.execute("SELECT COUNT(*) c, COALESCE(SUM(amount),0) s FROM txns"
                                   " WHERE status='pending' AND type='deposit'").fetchone(),
        "wd_pending": con.execute("SELECT COUNT(*) c, COALESCE(SUM(amount),0) s FROM txns"
                                  " WHERE status='pending' AND type='withdraw'").fetchone(),
    }
    deps = con.execute("SELECT t.*, u.phone FROM txns t JOIN users u ON u.id=t.user_id"
                       " WHERE t.status='pending' AND t.type='deposit' ORDER BY t.id DESC").fetchall()
    wds = con.execute("SELECT t.*, u.phone FROM txns t JOIN users u ON u.id=t.user_id"
                      " WHERE t.status='pending' AND t.type='withdraw' ORDER BY t.id DESC").fetchall()
    users = con.execute("SELECT * FROM users ORDER BY id DESC LIMIT 50").fetchall()
    return render_template("admin.html", s=s, deps=deps, wds=wds, users=users)


@app.route("/admin/txn/<int:tid>/<action>", methods=["POST"])
@admin_required
def admin_txn(tid, action):
    con = db()
    t = con.execute("SELECT * FROM txns WHERE id=? AND status='pending'", (tid,)).fetchone()
    if t and action in ("approve", "reject"):
        if action == "approve":
            if t["type"] == "deposit":
                con.execute("UPDATE users SET balance=balance+? WHERE id=?", (t["amount"], t["user_id"]))
            con.execute("UPDATE txns SET status='approved' WHERE id=?", (tid,))
        else:
            if t["type"] == "withdraw":     # refund held money
                con.execute("UPDATE users SET balance=balance+? WHERE id=?", (t["amount"], t["user_id"]))
                txn(con, t["user_id"], "refund", t["amount"], note="Withdraw rejected — refunded")
            con.execute("UPDATE txns SET status='rejected' WHERE id=?", (tid,))
        con.commit()
    return redirect(url_for("admin"))


# ----------------------------------------------------------------------------
# PWA + favicon
# ----------------------------------------------------------------------------
@app.route("/sw.js")
def sw():
    resp = send_from_directory(app.static_folder, "sw.js")
    resp.headers["Content-Type"] = "application/javascript"
    resp.headers["Service-Worker-Allowed"] = "/"
    return resp


if __name__ == "__main__":
    # 0.0.0.0 -> reachable from phone/PC on the same network + sandbox preview
    app.run(host="0.0.0.0", port=PORT, threaded=True)
