import csv
import hashlib
import hmac
import io
import os
import re
import secrets
import smtplib
import uuid
from contextlib import contextmanager
from datetime import date, datetime, timedelta
from email.message import EmailMessage
from functools import wraps

import mysql.connector
from flask import (
    Flask,
    Response,
    abort,
    flash,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config

app = Flask(__name__)
app.config.from_object(Config)

PRIVATE_UPLOAD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "private_uploads")
os.makedirs(PRIVATE_UPLOAD_DIR, exist_ok=True)
ALLOWED_ID_EXTS = {".png", ".jpg", ".jpeg", ".pdf"}
PATIENT_ID_TYPES = ("Aadhaar Card", "PAN Card", "Passport", "Voter ID", "Driving License")
DOCTOR_ID_TYPES = ("Medical Council Reg ID", "Aadhaar Card", "Passport", "PAN Card")
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
OTP_EXPIRY_MINUTES = 10
OTP_MAX_ATTEMPTS = 5

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^[0-9+\-\s()]{7,20}$")
BLOOD_GROUPS = ("A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-", "Unknown")
GENDERS = ("Male", "Female", "Other")
CAMP_STATUSES = ("upcoming", "ongoing", "completed", "cancelled")
APPT_STATUSES = ("pending", "confirmed", "completed", "cancelled")
USER_ROLES = ("admin", "doctor", "staff", "patient")


# ---------------------------------------------------------------------------
# Database & Transaction Helpers
# ---------------------------------------------------------------------------
def get_db_connection():
    return mysql.connector.connect(
        host=app.config["MYSQL_HOST"],
        port=app.config["MYSQL_PORT"],
        user=app.config["MYSQL_USER"],
        password=app.config["MYSQL_PASSWORD"],
        database=app.config["MYSQL_DATABASE"],
        autocommit=False,
    )


@contextmanager
def db_cursor(dictionary=True, commit=False):
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=dictionary)
        yield conn, cursor
        if commit:
            conn.commit()
    except Exception:
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
        raise
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def generate_code(cursor, table: str, column: str, prefix: str, pad: int = 4) -> str:
    """Generate a sequential human-readable code (only called with internal constants)."""
    allowed = {
        ("patients", "patient_code"),
        ("doctors", "doctor_code"),
        ("camps", "camp_code"),
        ("appointments", "appointment_number"),
        ("health_records", "record_code"),
        ("medicines", "medicine_code"),
        ("medicine_distributions", "distribution_code"),
    }
    if (table, column) not in allowed:
        raise ValueError("Unsupported code table/column")

    cursor.execute(f"SELECT {column} AS code FROM {table} WHERE {column} LIKE %s ORDER BY id DESC LIMIT 1", (f"{prefix}%",))
    row = cursor.fetchone()
    next_num = 1
    if row and row.get("code"):
        match = re.search(r"(\d+)$", row["code"])
        if match:
            next_num = int(match.group(1)) + 1
    elif prefix.startswith(("PAT-", "DOC-", "MED-")):
        next_num = 1001
    return f"{prefix}{next_num:0{pad}d}"


def log_audit(cursor, action: str, entity_type: str, entity_id=None, details: str = ""):
    user_id = session.get("user_id")
    user_name = session.get("user_name", "System")
    ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr or "")[:45]
    cursor.execute(
        """
        INSERT INTO audit_logs (user_id, user_name, action, entity_type, entity_id, details, ip_address)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (user_id, user_name, action[:80], entity_type[:60], str(entity_id)[:60] if entity_id is not None else None, details, ip_addr),
    )


# ---------------------------------------------------------------------------
# Security: CSRF, Headers, Auth & RBAC
# ---------------------------------------------------------------------------
def get_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = get_csrf_token
app.jinja_env.globals["today_iso"] = lambda: date.today().isoformat()
app.jinja_env.globals["app_config"] = Config


@app.before_request
def protect_csrf():
    if request.method == "POST":
        expected = session.get("_csrf_token", "")
        supplied = request.form.get("csrf_token") or request.headers.get("X-CSRFToken", "")
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            flash("Your session form token expired or was invalid. Please try again.", "danger")
            return redirect(request.referrer or url_for("login"))


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.context_processor
def inject_globals():
    alerts = {"low_stock": 0, "expired": 0, "pending_verifications": 0}
    my_identity = {"email_verified": False, "identity_status": "unverified"}
    if session.get("user_id"):
        try:
            with db_cursor() as (_, cursor):
                cursor.execute(
                    """
                    SELECT email_verified, identity_status
                    FROM users WHERE id = %s
                    """,
                    (session.get("user_id"),),
                )
                me = cursor.fetchone()
                if me:
                    my_identity["email_verified"] = bool(me["email_verified"])
                    my_identity["identity_status"] = me["identity_status"]
                if session.get("user_role") in ("admin", "doctor", "staff"):
                    cursor.execute(
                        """
                        SELECT
                            SUM(CASE WHEN quantity_in_stock <= min_stock_level AND expiry_date >= CURDATE() THEN 1 ELSE 0 END) AS low_cnt,
                            SUM(CASE WHEN expiry_date < CURDATE() THEN 1 ELSE 0 END) AS exp_cnt
                        FROM medicines
                        """
                    )
                    row = cursor.fetchone() or {}
                    alerts["low_stock"] = int(row.get("low_cnt") or 0)
                    alerts["expired"] = int(row.get("exp_cnt") or 0)
                if session.get("user_role") == "admin":
                    cursor.execute("SELECT COUNT(*) AS cnt FROM users WHERE identity_status = 'pending'")
                    alerts["pending_verifications"] = int(cursor.fetchone()["cnt"])
        except mysql.connector.Error:
            pass
    return {"nav_alerts": alerts, "my_identity": my_identity, "current_year": date.today().year}


def auth_required(view_func):
    """Require any authenticated session (admin, staff, doctor, or patient)."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please sign in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped


def login_required(view_func):
    """Require a staff, doctor, or admin session (patients use /patient-portal)."""
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please sign in to access this workspace.", "warning")
            return redirect(url_for("login", next=request.path))
        if session.get("user_role") == "patient":
            flash("Redirected to your personal Patient Portal.", "info")
            return redirect(url_for("patient_portal"))
        return view_func(*args, **kwargs)

    return wrapped


def roles_required(*allowed_roles):
    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                flash("Please sign in to continue.", "warning")
                target = "admin_login" if allowed_roles == ("admin",) else "login"
                return redirect(url_for(target))
            if session.get("user_role") not in allowed_roles:
                abort(403)
            return view_func(*args, **kwargs)

        return wrapped

    return decorator


# ---------------------------------------------------------------------------
# Validation Helpers
# ---------------------------------------------------------------------------
def safe_int(value, default=None):
    try:
        if value is None or str(value).strip() == "":
            return default
        return int(value)
    except (ValueError, TypeError):
        return default


def safe_float(value, default=None):
    try:
        if value is None or str(value).strip() == "":
            return default
        return float(value)
    except (ValueError, TypeError):
        return default


def parse_date(value):
    if not value:
        return None
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%d").date()
    except ValueError:
        return None


def parse_time(value):
    if not value:
        return None
    for fmt in ("%H:%M", "%H:%M:%S"):
        try:
            return datetime.strptime(value.strip(), fmt).time()
        except ValueError:
            continue
    return None


def validate_password_strength(password: str) -> list[str]:
    issues = []
    if len(password) < 8:
        issues.append("at least 8 characters")
    if not re.search(r"[A-Z]", password):
        issues.append("an uppercase letter")
    if not re.search(r"[a-z]", password):
        issues.append("a lowercase letter")
    if not re.search(r"\d", password):
        issues.append("a number")
    return issues


def calc_age_from_dob(dob: date) -> int:
    today = date.today()
    return today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))


def format_time_str(value) -> str:
    """Format MySQL TIME (timedelta) or datetime.time to HH:MM."""
    if value is None:
        return ""
    if isinstance(value, timedelta):
        total = int(value.total_seconds())
        return f"{total // 3600:02d}:{(total % 3600) // 60:02d}"
    return value.strftime("%H:%M")


app.jinja_env.filters["hhmm"] = format_time_str


def csv_safe(val):
    """Prevent CSV formula injection in spreadsheet software."""
    text = "" if val is None else str(val)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def build_csv_response(filename: str, headers: list[str], rows: list[list]):
    buf = io.StringIO()
    buf.write("\ufeff")  # UTF-8 BOM for Microsoft Excel
    writer = csv.writer(buf)
    writer.writerow(headers)
    for row in rows:
        writer.writerow([csv_safe(col) for col in row])
    return Response(
        buf.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def validate_safe_redirect(target: str) -> str:
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("dashboard")


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------
@app.errorhandler(403)
def forbidden(_err):
    return (
        render_template(
            "error.html",
            code=403,
            title="Access Restricted",
            message="You do not have permission to perform this action with your current role.",
        ),
        403,
    )


@app.errorhandler(404)
def not_found(_err):
    return (
        render_template(
            "error.html",
            code=404,
            title="Page Not Found",
            message="The requested page could not be found. It may have been moved or removed.",
        ),
        404,
    )


@app.errorhandler(mysql.connector.Error)
def handle_db_error(err):
    app.logger.error("MySQL Error: %s", err)
    return (
        render_template(
            "error.html",
            code=503,
            title="Database Connection Issue",
            message=(
                "Could not complete the database request. Please confirm that MySQL is running, "
                "database.sql has been imported into health_camp_db, and your .env credentials are correct."
            ),
        ),
        503,
    )


@app.errorhandler(500)
def server_error(_err):
    return (
        render_template(
            "error.html",
            code=500,
            title="Unexpected Server Error",
            message="Something went wrong while processing your request. Please try again or contact the administrator.",
        ),
        500,
    )


# ---------------------------------------------------------------------------
# Public Landing Page & Contact
# ---------------------------------------------------------------------------
@app.route("/")
def home():
    summary = {"patients": 0, "doctors": 0, "camps": 0, "medicines": 0}
    upcoming_camps = []
    home_charts = {"camp_labels": [], "camp_appts": [], "spec_labels": [], "spec_counts": []}
    db_ready = True
    try:
        with db_cursor() as (_, cursor):
            for key, table in [
                ("patients", "patients"),
                ("doctors", "doctors"),
                ("camps", "camps"),
                ("medicines", "medicines"),
            ]:
                cursor.execute(f"SELECT COUNT(*) AS cnt FROM {table}")
                summary[key] = int(cursor.fetchone()["cnt"])
            cursor.execute(
                """
                SELECT camp_code, camp_name, location, camp_date, start_time, end_time, capacity, status
                FROM camps
                WHERE status IN ('upcoming', 'ongoing') AND camp_date >= CURDATE()
                ORDER BY camp_date ASC
                LIMIT 3
                """
            )
            upcoming_camps = cursor.fetchall()
            cursor.execute(
                """
                SELECT DATE_FORMAT(c.camp_date, '%b %Y') AS label,
                       DATE_FORMAT(c.camp_date, '%Y-%m') AS ym,
                       COUNT(a.id) AS appt_cnt
                FROM camps c
                LEFT JOIN appointments a ON a.camp_id = c.id AND a.status != 'cancelled'
                GROUP BY ym, label
                ORDER BY ym ASC
                LIMIT 6
                """
            )
            c_rows = cursor.fetchall()
            home_charts["camp_labels"] = [r["label"] for r in c_rows]
            home_charts["camp_appts"] = [int(r["appt_cnt"]) for r in c_rows]

            cursor.execute(
                """
                SELECT specialization, COUNT(*) AS cnt
                FROM doctors
                WHERE status = 'active'
                GROUP BY specialization
                ORDER BY cnt DESC
                LIMIT 5
                """
            )
            s_rows = cursor.fetchall()
            home_charts["spec_labels"] = [r["specialization"] for r in s_rows]
            home_charts["spec_counts"] = [int(r["cnt"]) for r in s_rows]
    except mysql.connector.Error:
        db_ready = False

    return render_template(
        "home.html",
        summary=summary,
        upcoming_camps=upcoming_camps,
        home_charts=home_charts,
        db_ready=db_ready,
    )


@app.route("/contact", methods=["POST"])
def contact():
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    subject = request.form.get("subject", "").strip()
    message = request.form.get("message", "").strip()

    if not name or not EMAIL_RE.match(email) or not subject or not message:
        flash("Please complete your name, a valid email address, subject, and message.", "danger")
        return redirect(url_for("home") + "#contact")

    with db_cursor(commit=True) as (_, cursor):
        cursor.execute(
            """
            INSERT INTO contact_messages (name, email, phone, subject, message)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (name[:120], email[:120], phone[:25], subject[:150], message[:2000]),
        )
    flash("Thank you for reaching out. Your message has been received by our health camp team.", "success")
    return redirect(url_for("home") + "#contact")


# ---------------------------------------------------------------------------
# Authentication Routes (Patient/Doctor Portal + Separate Admin Portal)
# ---------------------------------------------------------------------------
def _start_user_session(user):
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["user_name"] = user["full_name"]
    session["user_email"] = user["email"]
    session["user_role"] = user["role"]
    session["patient_id"] = user.get("patient_id")
    session["doctor_id"] = user.get("doctor_id")
    session["_csrf_token"] = secrets.token_urlsafe(32)


def _hash_secret_value(raw: str) -> str:
    """Keyed HMAC-SHA256 digest so raw government IDs and OTPs are never stored."""
    key = app.config["SECRET_KEY"].encode("utf-8")
    normalized = re.sub(r"[\s\-]+", "", raw.strip().upper()).encode("utf-8")
    return hmac.new(key, normalized, hashlib.sha256).hexdigest()


def _save_identity_document(file_storage) -> tuple[str | None, str | None]:
    """Validate and save an uploaded ID proof outside /static with a random UUID name."""
    if not file_storage or not file_storage.filename:
        return None, None
    ext = os.path.splitext(file_storage.filename)[1].lower()
    if ext not in ALLOWED_ID_EXTS:
        return None, "ID document must be a PNG, JPG, JPEG, or PDF file."
    safe_name = f"id_{uuid.uuid4().hex}{ext}"
    dest = os.path.join(PRIVATE_UPLOAD_DIR, safe_name)
    file_storage.save(dest)
    return safe_name, None


def _issue_otp(cursor, user_id: int, email: str, purpose: str = "email_verify") -> tuple[str, bool]:
    """Create a fresh hashed 6-digit OTP; sends via SMTP if configured else returns demo code."""
    cursor.execute(
        "UPDATE user_verifications SET used_at = NOW() WHERE user_id = %s AND purpose = %s AND used_at IS NULL",
        (user_id, purpose),
    )
    code = f"{secrets.randbelow(900000) + 100000:06d}"
    otp_hash = _hash_secret_value(f"{user_id}:{purpose}:{code}")
    expires_at = datetime.now() + timedelta(minutes=OTP_EXPIRY_MINUTES)
    cursor.execute(
        """
        INSERT INTO user_verifications (user_id, purpose, otp_hash, expires_at)
        VALUES (%s, %s, %s, %s)
        """,
        (user_id, purpose, otp_hash, expires_at),
    )

    sent_email = False
    smtp_host = os.getenv("SMTP_HOST", "").strip()
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_pass = os.getenv("SMTP_PASSWORD", "").strip()
    if smtp_host and smtp_user and smtp_pass:
        try:
            msg = EmailMessage()
            msg["Subject"] = "HealthCamp Pro - Identity Verification Code"
            msg["From"] = smtp_user
            msg["To"] = email
            msg.set_content(
                f"Your HealthCamp Pro verification code is: {code}\n"
                f"It expires in {OTP_EXPIRY_MINUTES} minutes. If you did not request this, ignore this email."
            )
            with smtplib.SMTP(smtp_host, int(os.getenv("SMTP_PORT", "587")), timeout=10) as smtp:
                smtp.starttls()
                smtp.login(smtp_user, smtp_pass)
                smtp.send_message(msg)
            sent_email = True
        except Exception as exc:
            app.logger.warning("SMTP send failed, falling back to demo banner: %s", exc)
    return code, sent_email


def _check_account_lock(user) -> str | None:
    locked_until = user.get("locked_until")
    if locked_until and locked_until > datetime.now():
        mins = max(1, int((locked_until - datetime.now()).total_seconds() // 60) + 1)
        return f"Account temporarily locked after repeated failed attempts. Try again in {mins} minute(s)."
    return None


def _record_failed_login(cursor, user):
    attempts = int(user.get("failed_attempts") or 0) + 1
    if attempts >= MAX_LOGIN_ATTEMPTS:
        lock_time = datetime.now() + timedelta(minutes=LOCKOUT_MINUTES)
        cursor.execute(
            "UPDATE users SET failed_attempts = %s, locked_until = %s WHERE id = %s",
            (attempts, lock_time, user["id"]),
        )
        log_audit(cursor, "ACCOUNT_LOCKED", "user", user["id"], f"Locked {LOCKOUT_MINUTES}m after {attempts} failed logins.")
    else:
        cursor.execute("UPDATE users SET failed_attempts = %s WHERE id = %s", (attempts, user["id"]))


@app.route("/login", methods=["GET", "POST"])
def login():
    """Public login strictly for Patients and Doctors with lockout protection."""
    if session.get("user_id"):
        return redirect(url_for("patient_portal" if session.get("user_role") == "patient" else "dashboard"))

    active_role = request.args.get("role", "patient").strip().lower()
    if active_role not in ("patient", "doctor"):
        active_role = "patient"

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        active_role = request.form.get("portal_role", "patient").strip().lower()
        if active_role not in ("patient", "doctor"):
            active_role = "patient"

        if not EMAIL_RE.match(email) or not password:
            flash("Please enter a valid email address and password.", "danger")
            return render_template("login.html", email=email, active_role=active_role)

        with db_cursor(commit=True) as (_, cursor):
            cursor.execute(
                """
                SELECT id, full_name, email, password_hash, role, patient_id, doctor_id,
                       is_active, email_verified, identity_status, failed_attempts, locked_until
                FROM users WHERE email = %s
                """,
                (email,),
            )
            user = cursor.fetchone()

            if user:
                lock_msg = _check_account_lock(user)
                if lock_msg:
                    flash(lock_msg, "danger")
                    return render_template("login.html", email=email, active_role=active_role)

            if user and user["is_active"] and check_password_hash(user["password_hash"], password):
                if user["role"] in ("admin", "staff"):
                    flash(
                        "Administrator and staff accounts must sign in through the separate Admin Portal link in the homepage footer.",
                        "warning",
                    )
                    return render_template("login.html", email=email, active_role=active_role)

                _start_user_session(user)
                cursor.execute(
                    "UPDATE users SET last_login = NOW(), failed_attempts = 0, locked_until = NULL WHERE id = %s",
                    (user["id"],),
                )
                log_audit(cursor, "LOGIN", "user", user["id"], f"Signed in via portal as {user['role']}.")

                flash(f"Welcome back, {user['full_name']}!", "success")
                if user["role"] == "patient":
                    return redirect(url_for("patient_portal"))
                return redirect(validate_safe_redirect(request.args.get("next", "")))

            if user and not user["is_active"]:
                flash("This account has been deactivated. Please contact support.", "danger")
            else:
                if user:
                    _record_failed_login(cursor, user)
                    left = max(0, MAX_LOGIN_ATTEMPTS - (int(user.get("failed_attempts") or 0) + 1))
                    if left > 0:
                        flash(f"Invalid email or password. {left} attempt(s) remaining before temporary lockout.", "danger")
                    else:
                        flash(f"Too many failed attempts. Account locked for {LOCKOUT_MINUTES} minutes.", "danger")
                else:
                    flash("Invalid email address or password. Please try again.", "danger")
        return render_template("login.html", email=email, active_role=active_role)

    return render_template("login.html", active_role=active_role)


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    """Dedicated separate login route for Administrators and Camp Staff with lockout protection."""
    if session.get("user_id"):
        if session.get("user_role") in ("admin", "staff"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("patient_portal" if session.get("user_role") == "patient" else "dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not EMAIL_RE.match(email) or not password:
            flash("Please enter a valid admin email address and password.", "danger")
            return render_template("admin_login.html", email=email)

        with db_cursor(commit=True) as (_, cursor):
            cursor.execute(
                """
                SELECT id, full_name, email, password_hash, role, patient_id, doctor_id,
                       is_active, failed_attempts, locked_until
                FROM users WHERE email = %s
                """,
                (email,),
            )
            user = cursor.fetchone()

            if user:
                lock_msg = _check_account_lock(user)
                if lock_msg:
                    flash(lock_msg, "danger")
                    return render_template("admin_login.html", email=email)

            if user and user["is_active"] and check_password_hash(user["password_hash"], password):
                if user["role"] not in ("admin", "staff"):
                    flash("This portal is restricted to Administrators and Camp Staff. Please use the Patient & Doctor Sign In.", "warning")
                    return render_template("admin_login.html", email=email)

                _start_user_session(user)
                cursor.execute(
                    "UPDATE users SET last_login = NOW(), failed_attempts = 0, locked_until = NULL WHERE id = %s",
                    (user["id"],),
                )
                log_audit(cursor, "ADMIN_LOGIN", "user", user["id"], f"Signed in via Admin Portal as {user['role']}.")
                flash(f"Welcome back, {user['full_name']}.", "success")
                return redirect(validate_safe_redirect(request.args.get("next", "")))

            if user and not user["is_active"]:
                flash("This administrator account is disabled.", "danger")
            else:
                if user:
                    _record_failed_login(cursor, user)
                flash("Invalid administrator credentials.", "danger")
        return render_template("admin_login.html", email=email)

    return render_template("admin_login.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    """Public self-registration for Patients and Doctors with identity authentication."""
    if session.get("user_id"):
        return redirect(url_for("patient_portal" if session.get("user_role") == "patient" else "dashboard"))

    role = (request.form.get("role") if request.method == "POST" else request.args.get("role", "patient")).strip().lower()
    if role not in ("patient", "doctor"):
        role = "patient"
    id_types = DOCTOR_ID_TYPES if role == "doctor" else PATIENT_ID_TYPES

    with db_cursor() as (_, cursor):
        cursor.execute("SELECT id, camp_name, camp_date FROM camps WHERE status IN ('upcoming', 'ongoing') ORDER BY camp_date ASC")
        camps = cursor.fetchall()

    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        id_type = request.form.get("id_type", "").strip()
        id_number = request.form.get("id_number", "").strip()

        errors = []
        if not full_name:
            errors.append("Full name is required.")
        if not EMAIL_RE.match(email):
            errors.append("Please enter a valid email address.")
        if not PHONE_RE.match(phone):
            errors.append("Please enter a valid phone number.")
        if password != confirm_password:
            errors.append("Passwords do not match.")
        pw_issues = validate_password_strength(password)
        if pw_issues:
            errors.append("Password must include " + ", ".join(pw_issues) + ".")
        if id_type not in id_types:
            errors.append("Please select a valid identity proof type.")
        cleaned_id = re.sub(r"[\s\-]+", "", id_number)
        if len(cleaned_id) < 6 or len(cleaned_id) > 25:
            errors.append("Please enter a valid identity number (6-25 characters).")

        if role == "patient":
            dob = parse_date(request.form.get("dob", ""))
            age = safe_int(request.form.get("age"))
            gender = request.form.get("gender", "").strip()
            blood_group = request.form.get("blood_group", "Unknown").strip() or "Unknown"
            emergency_contact = request.form.get("emergency_contact", "").strip()
            address = request.form.get("address", "").strip()
            if dob:
                if dob > date.today():
                    errors.append("Date of birth cannot be in the future.")
                else:
                    age = calc_age_from_dob(dob)
            if age is None or age < 0 or age > 130:
                errors.append("Please provide a valid age or date of birth.")
            if gender not in GENDERS:
                errors.append("Please select your gender.")
            if blood_group not in BLOOD_GROUPS:
                blood_group = "Unknown"
        else:
            specialization = request.form.get("specialization", "").strip()
            qualification = request.form.get("qualification", "").strip()
            availability = request.form.get("availability", "").strip() or "Mon-Sat, 09:00-14:00"
            assigned_camp_id = safe_int(request.form.get("assigned_camp_id"))
            if not specialization or not qualification:
                errors.append("Specialization and qualification are required for doctor registration.")

        id_doc_filename, doc_err = _save_identity_document(request.files.get("id_document"))
        if doc_err:
            errors.append(doc_err)

        if errors:
            if id_doc_filename:
                try:
                    os.remove(os.path.join(PRIVATE_UPLOAD_DIR, id_doc_filename))
                except OSError:
                    pass
            for err in errors:
                flash(err, "danger")
            return render_template(
                "signup.html",
                role=role,
                camps=camps,
                genders=GENDERS,
                blood_groups=BLOOD_GROUPS,
                id_types=id_types,
                form_data=request.form,
            )

        id_hash = _hash_secret_value(f"{id_type}:{cleaned_id}")
        id_last4 = cleaned_id[-4:].upper()

        try:
            with db_cursor(commit=True) as (_, cursor):
                cursor.execute("SELECT id FROM users WHERE email = %s", (email,))
                if cursor.fetchone():
                    if id_doc_filename:
                        try:
                            os.remove(os.path.join(PRIVATE_UPLOAD_DIR, id_doc_filename))
                        except OSError:
                            pass
                    flash("An account with this email already exists. Please sign in instead.", "warning")
                    return render_template(
                        "signup.html",
                        role=role,
                        camps=camps,
                        genders=GENDERS,
                        blood_groups=BLOOD_GROUPS,
                        id_types=id_types,
                        form_data=request.form,
                    )

                cursor.execute("SELECT id FROM users WHERE id_number_hash = %s", (id_hash,))
                if cursor.fetchone():
                    if id_doc_filename:
                        try:
                            os.remove(os.path.join(PRIVATE_UPLOAD_DIR, id_doc_filename))
                        except OSError:
                            pass
                    flash("An account is already registered with this identity document number.", "warning")
                    return render_template(
                        "signup.html",
                        role=role,
                        camps=camps,
                        genders=GENDERS,
                        blood_groups=BLOOD_GROUPS,
                        id_types=id_types,
                        form_data=request.form,
                    )

                pw_hash = generate_password_hash(password, method="pbkdf2:sha256")
                patient_id = None
                doctor_id = None

                if role == "patient":
                    code = generate_code(cursor, "patients", "patient_code", "PAT-", pad=4)
                    cursor.execute(
                        """
                        INSERT INTO patients (
                            patient_code, full_name, dob, age, gender, phone, email,
                            address, blood_group, emergency_contact, medical_history
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (code, full_name[:120], dob, age, gender, phone[:25], email, address, blood_group, emergency_contact[:120], ""),
                    )
                    patient_id = cursor.lastrowid
                    profile_code = code
                else:
                    code = generate_code(cursor, "doctors", "doctor_code", "DOC-", pad=4)
                    cursor.execute(
                        """
                        INSERT INTO doctors (
                            doctor_code, full_name, specialization, qualification,
                            phone, email, availability, assigned_camp_id, status
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'active')
                        """,
                        (code, full_name[:120], specialization[:100], qualification[:120], phone[:25], email, availability[:120], assigned_camp_id),
                    )
                    doctor_id = cursor.lastrowid
                    profile_code = code

                cursor.execute(
                    """
                    INSERT INTO users (
                        full_name, email, password_hash, role, patient_id, doctor_id,
                        is_active, email_verified, id_type, id_last4, id_number_hash,
                        id_doc_filename, identity_status
                    ) VALUES (%s, %s, %s, %s, %s, %s, 1, 0, %s, %s, %s, %s, 'pending')
                    """,
                    (full_name[:120], email, pw_hash, role, patient_id, doctor_id, id_type, id_last4, id_hash, id_doc_filename),
                )
                uid = cursor.lastrowid
                otp_code, sent_email = _issue_otp(cursor, uid, email, "email_verify")

                _start_user_session(
                    {
                        "id": uid,
                        "full_name": full_name[:120],
                        "email": email,
                        "role": role,
                        "patient_id": patient_id,
                        "doctor_id": doctor_id,
                    }
                )
                if not sent_email:
                    session["demo_otp_preview"] = otp_code
                log_audit(cursor, "SELF_SIGNUP", "user", uid, f"Registered {role} ({profile_code}) with {id_type} ending {id_last4}.")

            flash(
                f"Account created ({profile_code})! Please confirm your email with the 6-digit verification code below.",
                "success",
            )
            return redirect(url_for("verify_identity"))
        except mysql.connector.IntegrityError:
            flash("An account with this email or identity number already exists.", "danger")
            return render_template(
                "signup.html",
                role=role,
                camps=camps,
                genders=GENDERS,
                blood_groups=BLOOD_GROUPS,
                id_types=id_types,
                form_data=request.form,
            )

    return render_template(
        "signup.html",
        role=role,
        camps=camps,
        genders=GENDERS,
        blood_groups=BLOOD_GROUPS,
        id_types=id_types,
        form_data={},
    )


# ---------------------------------------------------------------------------
# User Identity Authentication & OTP Verification
# ---------------------------------------------------------------------------
@app.route("/verify-identity")
@auth_required
def verify_identity():
    uid = session.get("user_id")
    role = session.get("user_role")
    id_types = DOCTOR_ID_TYPES if role == "doctor" else PATIENT_ID_TYPES
    with db_cursor() as (_, cursor):
        cursor.execute(
            """
            SELECT id, full_name, email, role, email_verified, id_type, id_last4,
                   id_doc_filename, identity_status, identity_notes, verified_at
            FROM users WHERE id = %s
            """,
            (uid,),
        )
        me = cursor.fetchone()
    demo_otp = session.pop("demo_otp_preview", None)
    return render_template("verify_identity.html", me=me, id_types=id_types, demo_otp=demo_otp)


@app.route("/verify-identity/send-otp", methods=["POST"])
@auth_required
def verify_send_otp():
    uid = session.get("user_id")
    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT email, email_verified FROM users WHERE id = %s", (uid,))
        me = cursor.fetchone()
        if not me:
            abort(404)
        if me["email_verified"]:
            flash("Your email identity is already verified.", "info")
            return redirect(url_for("verify_identity"))
        otp_code, sent_email = _issue_otp(cursor, uid, me["email"], "email_verify")
        log_audit(cursor, "SEND_OTP", "user", uid, "Issued email verification OTP.")
    if sent_email:
        flash("A 6-digit verification code has been sent to your email address.", "success")
    else:
        session["demo_otp_preview"] = otp_code
        flash("Demo Mode (no SMTP server configured): your 6-digit verification code is displayed below.", "info")
    return redirect(url_for("verify_identity"))


@app.route("/verify-identity/confirm-otp", methods=["POST"])
@auth_required
def verify_confirm_otp():
    uid = session.get("user_id")
    entered = re.sub(r"\s+", "", request.form.get("otp_code", ""))
    if not re.fullmatch(r"\d{6}", entered):
        flash("Please enter the 6-digit numeric verification code.", "danger")
        return redirect(url_for("verify_identity"))

    with db_cursor(commit=True) as (_, cursor):
        cursor.execute(
            """
            SELECT id, otp_hash, expires_at, attempts
            FROM user_verifications
            WHERE user_id = %s AND purpose = 'email_verify' AND used_at IS NULL
            ORDER BY id DESC LIMIT 1
            """,
            (uid,),
        )
        rec = cursor.fetchone()
        if not rec:
            flash("No active verification code found. Please click 'Send Verification Code'.", "warning")
            return redirect(url_for("verify_identity"))
        if rec["expires_at"] < datetime.now():
            cursor.execute("UPDATE user_verifications SET used_at = NOW() WHERE id = %s", (rec["id"],))
            flash("This verification code has expired. Please request a new code.", "warning")
            return redirect(url_for("verify_identity"))
        if int(rec["attempts"]) >= OTP_MAX_ATTEMPTS:
            cursor.execute("UPDATE user_verifications SET used_at = NOW() WHERE id = %s", (rec["id"],))
            flash("Maximum OTP attempts exceeded. Please request a new code.", "danger")
            return redirect(url_for("verify_identity"))

        expected = _hash_secret_value(f"{uid}:email_verify:{entered}")
        if not hmac.compare_digest(expected, rec["otp_hash"]):
            cursor.execute("UPDATE user_verifications SET attempts = attempts + 1 WHERE id = %s", (rec["id"],))
            flash("Incorrect verification code. Please double-check and try again.", "danger")
            return redirect(url_for("verify_identity"))

        cursor.execute("UPDATE user_verifications SET used_at = NOW() WHERE id = %s", (rec["id"],))
        cursor.execute("UPDATE users SET email_verified = 1 WHERE id = %s", (uid,))
        log_audit(cursor, "EMAIL_VERIFIED", "user", uid, "Completed 6-digit OTP email verification.")

    flash("Email identity verified successfully!", "success")
    return redirect(url_for("verify_identity"))


@app.route("/verify-identity/submit-id", methods=["POST"])
@auth_required
def verify_submit_id():
    uid = session.get("user_id")
    role = session.get("user_role")
    id_types = DOCTOR_ID_TYPES if role == "doctor" else PATIENT_ID_TYPES
    id_type = request.form.get("id_type", "").strip()
    id_number = request.form.get("id_number", "").strip()
    cleaned_id = re.sub(r"[\s\-]+", "", id_number)

    if id_type not in id_types or len(cleaned_id) < 6 or len(cleaned_id) > 25:
        flash("Please select a valid identity type and enter a 6-25 character ID number.", "danger")
        return redirect(url_for("verify_identity"))

    new_doc, doc_err = _save_identity_document(request.files.get("id_document"))
    if doc_err:
        flash(doc_err, "danger")
        return redirect(url_for("verify_identity"))

    id_hash = _hash_secret_value(f"{id_type}:{cleaned_id}")
    id_last4 = cleaned_id[-4:].upper()

    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT id FROM users WHERE id_number_hash = %s AND id != %s", (id_hash, uid))
        if cursor.fetchone():
            if new_doc:
                try:
                    os.remove(os.path.join(PRIVATE_UPLOAD_DIR, new_doc))
                except OSError:
                    pass
            flash("This identity number is already registered to another account.", "danger")
            return redirect(url_for("verify_identity"))

        if new_doc:
            cursor.execute(
                """
                UPDATE users
                SET id_type=%s, id_last4=%s, id_number_hash=%s, id_doc_filename=%s,
                    identity_status='pending', identity_notes=NULL, verified_by=NULL, verified_at=NULL
                WHERE id=%s
                """,
                (id_type, id_last4, id_hash, new_doc, uid),
            )
        else:
            cursor.execute(
                """
                UPDATE users
                SET id_type=%s, id_last4=%s, id_number_hash=%s,
                    identity_status='pending', identity_notes=NULL, verified_by=NULL, verified_at=NULL
                WHERE id=%s
                """,
                (id_type, id_last4, id_hash, uid),
            )
        log_audit(cursor, "SUBMIT_IDENTITY", "user", uid, f"Submitted {id_type} ending {id_last4} for review.")

    flash("Identity proof submitted! An administrator will review and verify your account shortly.", "success")
    return redirect(url_for("verify_identity"))


@app.route("/identity-document/<int:user_id>")
@auth_required
def identity_document(user_id):
    """Protected download route: accessible ONLY by the account owner or an Administrator."""
    if session.get("user_id") != user_id and session.get("user_role") != "admin":
        abort(403)
    with db_cursor() as (_, cursor):
        cursor.execute("SELECT id_doc_filename FROM users WHERE id = %s", (user_id,))
        row = cursor.fetchone()
    if not row or not row.get("id_doc_filename"):
        abort(404)
    return send_from_directory(PRIVATE_UPLOAD_DIR, row["id_doc_filename"], as_attachment=False)


@app.route("/logout", methods=["POST"])
@auth_required
def logout():
    prev_role = session.get("user_role")
    try:
        with db_cursor(commit=True) as (_, cursor):
            log_audit(cursor, "LOGOUT", "user", session.get("user_id"), "Signed out of portal.")
    except mysql.connector.Error:
        pass
    session.clear()
    flash("You have been signed out securely.", "info")
    if prev_role in ("admin", "staff"):
        return redirect(url_for("admin_login"))
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Dedicated Self-Service Patient Portal
# ---------------------------------------------------------------------------
@app.route("/patient-portal")
@roles_required("patient")
def patient_portal():
    patient_id = session.get("patient_id")
    if not patient_id:
        flash("Your account is not linked to a patient profile yet. Please contact the camp desk.", "warning")
        return redirect(url_for("home"))

    with db_cursor() as (_, cursor):
        cursor.execute("SELECT * FROM patients WHERE id = %s", (patient_id,))
        patient = cursor.fetchone()
        if not patient:
            abort(404)

        cursor.execute(
            """
            SELECT a.*, d.full_name AS doctor_name, d.specialization, c.camp_name, c.location
            FROM appointments a
            JOIN doctors d ON d.id = a.doctor_id
            JOIN camps c ON c.id = a.camp_id
            WHERE a.patient_id = %s
            ORDER BY a.appointment_date DESC, a.appointment_time DESC
            """,
            (patient_id,),
        )
        appts = cursor.fetchall()

        cursor.execute(
            """
            SELECT hr.*, d.full_name AS doctor_name, d.specialization, c.camp_name, c.location
            FROM health_records hr
            LEFT JOIN doctors d ON d.id = hr.doctor_id
            LEFT JOIN camps c ON c.id = hr.camp_id
            WHERE hr.patient_id = %s
            ORDER BY hr.exam_date DESC, hr.id DESC
            """,
            (patient_id,),
        )
        records = cursor.fetchall()

        cursor.execute(
            """
            SELECT md.*, m.name AS medicine_name, m.unit, m.batch_number, c.camp_name
            FROM medicine_distributions md
            JOIN medicines m ON m.id = md.medicine_id
            LEFT JOIN camps c ON c.id = md.camp_id
            WHERE md.patient_id = %s
            ORDER BY md.distributed_at DESC
            """,
            (patient_id,),
        )
        distributions = cursor.fetchall()

        cursor.execute(
            """
            SELECT c.*,
                   (SELECT COUNT(*) FROM appointments a WHERE a.camp_id = c.id AND a.status != 'cancelled') AS booked_count
            FROM camps c
            WHERE c.status IN ('upcoming', 'ongoing') AND c.camp_date >= CURDATE()
            ORDER BY c.camp_date ASC
            """
        )
        upcoming_camps = cursor.fetchall()

        cursor.execute("SELECT id, full_name, specialization FROM doctors WHERE status = 'active' ORDER BY full_name ASC")
        active_doctors = cursor.fetchall()

    return render_template(
        "patient_portal.html",
        patient=patient,
        appointments=appts,
        records=records,
        distributions=distributions,
        upcoming_camps=upcoming_camps,
        doctors=active_doctors,
    )


@app.route("/patient-portal/book", methods=["POST"])
@roles_required("patient")
def patient_portal_book():
    patient_id = session.get("patient_id")
    camp_id = safe_int(request.form.get("camp_id"))
    doctor_id = safe_int(request.form.get("doctor_id"))
    appt_date = parse_date(request.form.get("appointment_date", ""))
    appt_time = parse_time(request.form.get("appointment_time", ""))
    reason = request.form.get("reason", "").strip()

    if not patient_id or not camp_id or not doctor_id or not appt_date or not appt_time:
        flash("Please select a health camp, doctor, date, and time slot.", "danger")
        return redirect(url_for("patient_portal"))
    if appt_date < date.today():
        flash("Please choose today or a future date for your appointment.", "danger")
        return redirect(url_for("patient_portal"))

    with db_cursor(commit=True) as (_, cursor):
        conflict = _check_appointment_conflicts(cursor, patient_id, doctor_id, camp_id, appt_date, appt_time)
        if conflict:
            flash(conflict, "warning")
            return redirect(url_for("patient_portal"))

        number = generate_code(cursor, "appointments", "appointment_number", f"APT-{appt_date.year}-", pad=4)
        cursor.execute(
            """
            INSERT INTO appointments (
                appointment_number, patient_id, doctor_id, camp_id,
                appointment_date, appointment_time, status, reason, notes, created_by
            ) VALUES (%s, %s, %s, %s, %s, %s, 'pending', %s, 'Self-booked via Patient Portal', %s)
            """,
            (number, patient_id, doctor_id, camp_id, appt_date, appt_time, reason[:255], session.get("user_id")),
        )
        log_audit(cursor, "PATIENT_BOOK_APPT", "appointment", number, f"Patient booked {number}.")

    flash(f"Appointment {number} requested successfully! Status: Pending confirmation.", "success")
    return redirect(url_for("patient_portal"))


@app.route("/patient-portal/appointments/<int:appt_id>/cancel", methods=["POST"])
@roles_required("patient")
def patient_portal_cancel(appt_id):
    patient_id = session.get("patient_id")
    with db_cursor(commit=True) as (_, cursor):
        cursor.execute(
            "SELECT appointment_number, status FROM appointments WHERE id = %s AND patient_id = %s",
            (appt_id, patient_id),
        )
        appt = cursor.fetchone()
        if not appt:
            flash("Appointment not found.", "warning")
            return redirect(url_for("patient_portal"))
        if appt["status"] not in ("pending", "confirmed"):
            flash("Only pending or confirmed appointments can be cancelled.", "warning")
            return redirect(url_for("patient_portal"))
        cursor.execute("UPDATE appointments SET status = 'cancelled' WHERE id = %s AND patient_id = %s", (appt_id, patient_id))
        log_audit(cursor, "PATIENT_CANCEL_APPT", "appointment", appt["appointment_number"], "Patient cancelled appointment.")
    flash(f"Appointment {appt['appointment_number']} has been cancelled.", "info")
    return redirect(url_for("patient_portal"))


# ---------------------------------------------------------------------------
# Admin Dashboard
# ---------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    with db_cursor() as (_, cursor):
        stats = {}
        for key, table in [
            ("patients", "patients"),
            ("doctors", "doctors"),
            ("camps", "camps"),
            ("appointments", "appointments"),
            ("medicines", "medicines"),
            ("records", "health_records"),
        ]:
            cursor.execute(f"SELECT COUNT(*) AS cnt FROM {table}")
            stats[key] = int(cursor.fetchone()["cnt"])

        cursor.execute("SELECT COALESCE(SUM(quantity_in_stock), 0) AS total_stock FROM medicines WHERE expiry_date >= CURDATE()")
        stats["available_stock"] = int(cursor.fetchone()["total_stock"])

        cursor.execute(
            """
            SELECT COUNT(*) AS cnt FROM medicines
            WHERE quantity_in_stock <= min_stock_level AND expiry_date >= CURDATE()
            """
        )
        stats["low_stock_count"] = int(cursor.fetchone()["cnt"])

        cursor.execute("SELECT COUNT(*) AS cnt FROM medicines WHERE expiry_date < CURDATE()")
        stats["expired_count"] = int(cursor.fetchone()["cnt"])

        cursor.execute(
            """
            SELECT id, patient_code, full_name, age, gender, blood_group, phone, created_at
            FROM patients
            ORDER BY created_at DESC, id DESC
            LIMIT 5
            """
        )
        recent_patients = cursor.fetchall()

        cursor.execute(
            """
            SELECT c.id, c.camp_code, c.camp_name, c.location, c.camp_date, c.start_time, c.end_time,
                   c.capacity, c.status,
                   (SELECT COUNT(*) FROM appointments a WHERE a.camp_id = c.id AND a.status != 'cancelled') AS booked_count
            FROM camps c
            WHERE c.status IN ('upcoming', 'ongoing')
            ORDER BY c.camp_date ASC
            LIMIT 5
            """
        )
        upcoming_camps = cursor.fetchall()

        cursor.execute(
            """
            SELECT a.id, a.appointment_number, a.appointment_date, a.appointment_time, a.status,
                   p.full_name AS patient_name, p.patient_code,
                   d.full_name AS doctor_name,
                   c.camp_name
            FROM appointments a
            JOIN patients p ON p.id = a.patient_id
            JOIN doctors d ON d.id = a.doctor_id
            JOIN camps c ON c.id = a.camp_id
            ORDER BY a.created_at DESC, a.id DESC
            LIMIT 6
            """
        )
        recent_appointments = cursor.fetchall()

        cursor.execute(
            """
            SELECT status, COUNT(*) AS cnt
            FROM appointments
            GROUP BY status
            """
        )
        appt_status_rows = {row["status"]: int(row["cnt"]) for row in cursor.fetchall()}
        appt_status_summary = {s: appt_status_rows.get(s, 0) for s in APPT_STATUSES}

        cursor.execute(
            """
            SELECT id, medicine_code, name, category, batch_number, expiry_date,
                   quantity_in_stock, min_stock_level, unit
            FROM medicines
            WHERE quantity_in_stock <= min_stock_level OR expiry_date < CURDATE()
            ORDER BY (expiry_date < CURDATE()) DESC, quantity_in_stock ASC
            LIMIT 6
            """
        )
        medicine_alerts = cursor.fetchall()

        # Monthly patient registrations (last 6 months including current)
        cursor.execute(
            """
            SELECT DATE_FORMAT(created_at, '%Y-%m') AS ym,
                   DATE_FORMAT(created_at, '%b %Y') AS label,
                   COUNT(*) AS cnt
            FROM patients
            WHERE created_at >= DATE_SUB(CURDATE(), INTERVAL 6 MONTH)
            GROUP BY ym, label
            ORDER BY ym ASC
            """
        )
        patient_monthly_rows = cursor.fetchall()

        # Monthly camp activity (camps held + appointments)
        cursor.execute(
            """
            SELECT DATE_FORMAT(c.camp_date, '%Y-%m') AS ym,
                   DATE_FORMAT(c.camp_date, '%b %Y') AS label,
                   COUNT(DISTINCT c.id) AS camp_cnt,
                   COUNT(a.id) AS appt_cnt
            FROM camps c
            LEFT JOIN appointments a ON a.camp_id = c.id AND a.status != 'cancelled'
            WHERE c.camp_date >= DATE_SUB(CURDATE(), INTERVAL 6 MONTH)
              AND c.camp_date <= DATE_ADD(CURDATE(), INTERVAL 2 MONTH)
            GROUP BY ym, label
            ORDER BY ym ASC
            """
        )
        camp_monthly_rows = cursor.fetchall()

        # Medicine stock by category (active non-expired)
        cursor.execute(
            """
            SELECT category, SUM(quantity_in_stock) AS total_qty
            FROM medicines
            WHERE expiry_date >= CURDATE()
            GROUP BY category
            ORDER BY total_qty DESC
            LIMIT 6
            """
        )
        med_cat_rows = cursor.fetchall()

    charts = {
        "patient_labels": [r["label"] for r in patient_monthly_rows],
        "patient_counts": [int(r["cnt"]) for r in patient_monthly_rows],
        "camp_labels": [r["label"] for r in camp_monthly_rows],
        "camp_counts": [int(r["camp_cnt"]) for r in camp_monthly_rows],
        "camp_appts": [int(r["appt_cnt"]) for r in camp_monthly_rows],
        "appt_labels": ["Pending", "Confirmed", "Completed", "Cancelled"],
        "appt_counts": [
            appt_status_summary["pending"],
            appt_status_summary["confirmed"],
            appt_status_summary["completed"],
            appt_status_summary["cancelled"],
        ],
        "med_cat_labels": [r["category"] for r in med_cat_rows],
        "med_cat_values": [int(r["total_qty"]) for r in med_cat_rows],
    }

    return render_template(
        "dashboard.html",
        stats=stats,
        recent_patients=recent_patients,
        upcoming_camps=upcoming_camps,
        recent_appointments=recent_appointments,
        appt_status_summary=appt_status_summary,
        medicine_alerts=medicine_alerts,
        charts=charts,
        today=date.today(),
    )


# ---------------------------------------------------------------------------
# Patient Management
# ---------------------------------------------------------------------------
@app.route("/patients")
@login_required
def patients():
    q = request.args.get("q", "").strip()
    gender = request.args.get("gender", "").strip()
    blood_group = request.args.get("blood_group", "").strip()

    sql = """
        SELECT p.*,
               (SELECT COUNT(*) FROM appointments a WHERE a.patient_id = p.id) AS appt_count,
               (SELECT COUNT(*) FROM health_records hr WHERE hr.patient_id = p.id) AS record_count
        FROM patients p
        WHERE 1=1
    """
    params = []
    if q:
        like = f"%{q}%"
        sql += " AND (p.full_name LIKE %s OR p.patient_code LIKE %s OR p.phone LIKE %s OR p.email LIKE %s)"
        params.extend([like, like, like, like])
    if gender in GENDERS:
        sql += " AND p.gender = %s"
        params.append(gender)
    if blood_group in BLOOD_GROUPS:
        sql += " AND p.blood_group = %s"
        params.append(blood_group)
    sql += " ORDER BY p.created_at DESC, p.id DESC"

    with db_cursor() as (_, cursor):
        cursor.execute(sql, params)
        rows = cursor.fetchall()

    return render_template(
        "patients.html",
        patients=rows,
        q=q,
        gender=gender,
        blood_group=blood_group,
        genders=GENDERS,
        blood_groups=BLOOD_GROUPS,
    )


def _extract_patient_form():
    full_name = request.form.get("full_name", "").strip()
    dob = parse_date(request.form.get("dob", ""))
    age = safe_int(request.form.get("age"))
    gender = request.form.get("gender", "").strip()
    phone = request.form.get("phone", "").strip()
    email = request.form.get("email", "").strip().lower() or None
    address = request.form.get("address", "").strip()
    blood_group = request.form.get("blood_group", "Unknown").strip() or "Unknown"
    emergency_contact = request.form.get("emergency_contact", "").strip()
    medical_history = request.form.get("medical_history", "").strip()

    errors = []
    if not full_name:
        errors.append("Full name is required.")
    if dob:
        if dob > date.today():
            errors.append("Date of birth cannot be in the future.")
        else:
            age = calc_age_from_dob(dob)
    if age is None or age < 0 or age > 130:
        errors.append("Please enter a valid age (0-130) or date of birth.")
    if gender not in GENDERS:
        errors.append("Please select a valid gender.")
    if not PHONE_RE.match(phone):
        errors.append("Please enter a valid phone number.")
    if email and not EMAIL_RE.match(email):
        errors.append("Please enter a valid email address.")
    if blood_group not in BLOOD_GROUPS:
        blood_group = "Unknown"

    data = {
        "full_name": full_name[:120],
        "dob": dob,
        "age": age,
        "gender": gender,
        "phone": phone[:25],
        "email": email[:120] if email else None,
        "address": address,
        "blood_group": blood_group,
        "emergency_contact": emergency_contact[:120],
        "medical_history": medical_history,
    }
    return data, errors


@app.route("/patients/new", methods=["GET", "POST"])
@login_required
def patient_new():
    if request.method == "POST":
        data, errors = _extract_patient_form()
        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template(
                "patient_form.html",
                patient=data,
                is_edit=False,
                genders=GENDERS,
                blood_groups=BLOOD_GROUPS,
            )

        with db_cursor(commit=True) as (_, cursor):
            code = generate_code(cursor, "patients", "patient_code", "PAT-", pad=4)
            cursor.execute(
                """
                INSERT INTO patients (
                    patient_code, full_name, dob, age, gender, phone, email,
                    address, blood_group, emergency_contact, medical_history
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    code,
                    data["full_name"],
                    data["dob"],
                    data["age"],
                    data["gender"],
                    data["phone"],
                    data["email"],
                    data["address"],
                    data["blood_group"],
                    data["emergency_contact"],
                    data["medical_history"],
                ),
            )
            patient_id = cursor.lastrowid
            log_audit(cursor, "CREATE_PATIENT", "patient", code, f"Registered patient {data['full_name']}.")

        flash(f"Patient {data['full_name']} registered with ID {code}.", "success")
        return redirect(url_for("patient_profile", patient_id=patient_id))

    return render_template(
        "patient_form.html",
        patient=None,
        is_edit=False,
        genders=GENDERS,
        blood_groups=BLOOD_GROUPS,
    )


@app.route("/patients/<int:patient_id>/edit", methods=["GET", "POST"])
@login_required
def patient_edit(patient_id):
    with db_cursor() as (_, cursor):
        cursor.execute("SELECT * FROM patients WHERE id = %s", (patient_id,))
        existing = cursor.fetchone()
    if not existing:
        abort(404)

    if request.method == "POST":
        data, errors = _extract_patient_form()
        if errors:
            for err in errors:
                flash(err, "danger")
            data["id"] = patient_id
            data["patient_code"] = existing["patient_code"]
            return render_template(
                "patient_form.html",
                patient=data,
                is_edit=True,
                genders=GENDERS,
                blood_groups=BLOOD_GROUPS,
            )

        with db_cursor(commit=True) as (_, cursor):
            cursor.execute(
                """
                UPDATE patients
                SET full_name=%s, dob=%s, age=%s, gender=%s, phone=%s, email=%s,
                    address=%s, blood_group=%s, emergency_contact=%s, medical_history=%s
                WHERE id=%s
                """,
                (
                    data["full_name"],
                    data["dob"],
                    data["age"],
                    data["gender"],
                    data["phone"],
                    data["email"],
                    data["address"],
                    data["blood_group"],
                    data["emergency_contact"],
                    data["medical_history"],
                    patient_id,
                ),
            )
            log_audit(cursor, "UPDATE_PATIENT", "patient", existing["patient_code"], f"Updated profile for {data['full_name']}.")

        flash(f"Updated patient record {existing['patient_code']}.", "success")
        return redirect(url_for("patient_profile", patient_id=patient_id))

    return render_template(
        "patient_form.html",
        patient=existing,
        is_edit=True,
        genders=GENDERS,
        blood_groups=BLOOD_GROUPS,
    )


@app.route("/patients/<int:patient_id>")
@login_required
def patient_profile(patient_id):
    with db_cursor() as (_, cursor):
        cursor.execute("SELECT * FROM patients WHERE id = %s", (patient_id,))
        patient = cursor.fetchone()
        if not patient:
            abort(404)

        cursor.execute(
            """
            SELECT a.*, d.full_name AS doctor_name, d.specialization, c.camp_name, c.location
            FROM appointments a
            JOIN doctors d ON d.id = a.doctor_id
            JOIN camps c ON c.id = a.camp_id
            WHERE a.patient_id = %s
            ORDER BY a.appointment_date DESC, a.appointment_time DESC
            """,
            (patient_id,),
        )
        appts = cursor.fetchall()

        cursor.execute(
            """
            SELECT hr.*, d.full_name AS doctor_name, c.camp_name
            FROM health_records hr
            LEFT JOIN doctors d ON d.id = hr.doctor_id
            LEFT JOIN camps c ON c.id = hr.camp_id
            WHERE hr.patient_id = %s
            ORDER BY hr.exam_date DESC, hr.id DESC
            """,
            (patient_id,),
        )
        records = cursor.fetchall()

        cursor.execute(
            """
            SELECT md.*, m.name AS medicine_name, m.unit, m.batch_number, c.camp_name, u.full_name AS issued_by_name
            FROM medicine_distributions md
            JOIN medicines m ON m.id = md.medicine_id
            LEFT JOIN camps c ON c.id = md.camp_id
            LEFT JOIN users u ON u.id = md.distributed_by
            WHERE md.patient_id = %s
            ORDER BY md.distributed_at DESC
            """,
            (patient_id,),
        )
        distributions = cursor.fetchall()

    return render_template(
        "patient_profile.html",
        patient=patient,
        appointments=appts,
        records=records,
        distributions=distributions,
    )


@app.route("/patients/<int:patient_id>/delete", methods=["POST"])
@roles_required("admin")
def patient_delete(patient_id):
    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT patient_code, full_name FROM patients WHERE id = %s", (patient_id,))
        patient = cursor.fetchone()
        if not patient:
            flash("Patient record not found.", "warning")
            return redirect(url_for("patients"))
        cursor.execute("DELETE FROM patients WHERE id = %s", (patient_id,))
        log_audit(cursor, "DELETE_PATIENT", "patient", patient["patient_code"], f"Deleted patient {patient['full_name']}.")
    flash(f"Deleted patient {patient['full_name']} ({patient['patient_code']}).", "info")
    return redirect(url_for("patients"))


# ---------------------------------------------------------------------------
# Doctor Management
# ---------------------------------------------------------------------------
@app.route("/doctors")
@login_required
def doctors():
    q = request.args.get("q", "").strip()
    specialization = request.args.get("specialization", "").strip()
    status = request.args.get("status", "").strip()

    sql = """
        SELECT d.*, c.camp_name, c.camp_date,
               (SELECT COUNT(*) FROM appointments a WHERE a.doctor_id = d.id AND a.status != 'cancelled') AS appt_count
        FROM doctors d
        LEFT JOIN camps c ON c.id = d.assigned_camp_id
        WHERE 1=1
    """
    params = []
    if q:
        like = f"%{q}%"
        sql += " AND (d.full_name LIKE %s OR d.doctor_code LIKE %s OR d.specialization LIKE %s OR d.phone LIKE %s)"
        params.extend([like, like, like, like])
    if specialization:
        sql += " AND d.specialization = %s"
        params.append(specialization)
    if status in ("active", "inactive"):
        sql += " AND d.status = %s"
        params.append(status)
    sql += " ORDER BY d.created_at DESC, d.id DESC"

    with db_cursor() as (_, cursor):
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        cursor.execute("SELECT id, camp_code, camp_name, camp_date FROM camps ORDER BY camp_date DESC")
        camps = cursor.fetchall()
        cursor.execute("SELECT DISTINCT specialization FROM doctors ORDER BY specialization ASC")
        specializations = [r["specialization"] for r in cursor.fetchall()]

    return render_template(
        "doctors.html",
        doctors=rows,
        camps=camps,
        specializations=specializations,
        q=q,
        specialization=specialization,
        status=status,
    )


@app.route("/doctors/add", methods=["POST"])
@roles_required("admin")
def doctor_add():
    full_name = request.form.get("full_name", "").strip()
    specialization = request.form.get("specialization", "").strip()
    qualification = request.form.get("qualification", "").strip()
    phone = request.form.get("phone", "").strip()
    email = request.form.get("email", "").strip().lower() or None
    availability = request.form.get("availability", "").strip() or "Mon-Sat, 09:00-14:00"
    assigned_camp_id = safe_int(request.form.get("assigned_camp_id"))
    status = request.form.get("status", "active").strip()
    if status not in ("active", "inactive"):
        status = "active"

    if not full_name or not specialization or not qualification or not PHONE_RE.match(phone):
        flash("Please provide doctor name, specialization, qualification, and a valid phone number.", "danger")
        return redirect(url_for("doctors"))
    if email and not EMAIL_RE.match(email):
        flash("Please enter a valid doctor email address.", "danger")
        return redirect(url_for("doctors"))

    with db_cursor(commit=True) as (_, cursor):
        code = generate_code(cursor, "doctors", "doctor_code", "DOC-", pad=4)
        cursor.execute(
            """
            INSERT INTO doctors (doctor_code, full_name, specialization, qualification, phone, email, availability, assigned_camp_id, status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (code, full_name[:120], specialization[:100], qualification[:120], phone[:25], email, availability[:120], assigned_camp_id, status),
        )
        log_audit(cursor, "CREATE_DOCTOR", "doctor", code, f"Added doctor {full_name} ({specialization}).")

    flash(f"Doctor {full_name} added successfully ({code}).", "success")
    return redirect(url_for("doctors"))


@app.route("/doctors/<int:doctor_id>/edit", methods=["POST"])
@roles_required("admin")
def doctor_edit(doctor_id):
    full_name = request.form.get("full_name", "").strip()
    specialization = request.form.get("specialization", "").strip()
    qualification = request.form.get("qualification", "").strip()
    phone = request.form.get("phone", "").strip()
    email = request.form.get("email", "").strip().lower() or None
    availability = request.form.get("availability", "").strip() or "Mon-Sat, 09:00-14:00"
    assigned_camp_id = safe_int(request.form.get("assigned_camp_id"))
    status = request.form.get("status", "active").strip()
    if status not in ("active", "inactive"):
        status = "active"

    if not full_name or not specialization or not qualification or not PHONE_RE.match(phone):
        flash("Please provide valid doctor details.", "danger")
        return redirect(url_for("doctors"))
    if email and not EMAIL_RE.match(email):
        flash("Invalid email address.", "danger")
        return redirect(url_for("doctors"))

    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT doctor_code FROM doctors WHERE id = %s", (doctor_id,))
        existing = cursor.fetchone()
        if not existing:
            abort(404)
        cursor.execute(
            """
            UPDATE doctors
            SET full_name=%s, specialization=%s, qualification=%s, phone=%s, email=%s,
                availability=%s, assigned_camp_id=%s, status=%s
            WHERE id=%s
            """,
            (full_name[:120], specialization[:100], qualification[:120], phone[:25], email, availability[:120], assigned_camp_id, status, doctor_id),
        )
        log_audit(cursor, "UPDATE_DOCTOR", "doctor", existing["doctor_code"], f"Updated doctor {full_name}.")

    flash(f"Updated doctor {full_name}.", "success")
    return redirect(url_for("doctors"))


@app.route("/doctors/<int:doctor_id>/delete", methods=["POST"])
@roles_required("admin")
def doctor_delete(doctor_id):
    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT doctor_code, full_name FROM doctors WHERE id = %s", (doctor_id,))
        doctor = cursor.fetchone()
        if not doctor:
            flash("Doctor not found.", "warning")
            return redirect(url_for("doctors"))
        cursor.execute("SELECT COUNT(*) AS cnt FROM appointments WHERE doctor_id = %s", (doctor_id,))
        if cursor.fetchone()["cnt"] > 0:
            flash(
                f"Cannot delete {doctor['full_name']} because appointments exist for this doctor. "
                "Mark the doctor as inactive instead to preserve history.",
                "warning",
            )
            return redirect(url_for("doctors"))
        cursor.execute("DELETE FROM doctors WHERE id = %s", (doctor_id,))
        log_audit(cursor, "DELETE_DOCTOR", "doctor", doctor["doctor_code"], f"Deleted doctor {doctor['full_name']}.")
    flash(f"Deleted doctor {doctor['full_name']}.", "info")
    return redirect(url_for("doctors"))


# ---------------------------------------------------------------------------
# Health Camp Management
# ---------------------------------------------------------------------------
@app.route("/camps")
@login_required
def camps():
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()

    sql = """
        SELECT c.*,
               (SELECT COUNT(*) FROM appointments a WHERE a.camp_id = c.id AND a.status != 'cancelled') AS booked_count,
               (SELECT GROUP_CONCAT(d.full_name SEPARATOR ', ') FROM doctors d WHERE d.assigned_camp_id = c.id AND d.status = 'active') AS doctor_names,
               (SELECT COUNT(*) FROM doctors d WHERE d.assigned_camp_id = c.id AND d.status = 'active') AS doctor_count
        FROM camps c
        WHERE 1=1
    """
    params = []
    if q:
        like = f"%{q}%"
        sql += " AND (c.camp_name LIKE %s OR c.camp_code LIKE %s OR c.location LIKE %s)"
        params.extend([like, like, like])
    if status in CAMP_STATUSES:
        sql += " AND c.status = %s"
        params.append(status)
    sql += " ORDER BY c.camp_date DESC, c.id DESC"

    with db_cursor() as (_, cursor):
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        cursor.execute("SELECT status, COUNT(*) AS cnt FROM camps GROUP BY status")
        counts_map = {r["status"]: int(r["cnt"]) for r in cursor.fetchall()}

    return render_template(
        "camps.html",
        camps=rows,
        q=q,
        status=status,
        camp_statuses=CAMP_STATUSES,
        counts_map=counts_map,
    )


@app.route("/camps/add", methods=["POST"])
@roles_required("admin", "staff")
def camp_add():
    camp_name = request.form.get("camp_name", "").strip()
    location = request.form.get("location", "").strip()
    camp_date = parse_date(request.form.get("camp_date", ""))
    start_time = parse_time(request.form.get("start_time", ""))
    end_time = parse_time(request.form.get("end_time", ""))
    capacity = safe_int(request.form.get("capacity"), 100)
    status = request.form.get("status", "upcoming").strip()
    description = request.form.get("description", "").strip()

    if not camp_name or not location or not camp_date or not start_time or not end_time:
        flash("Camp name, location, date, start time, and end time are required.", "danger")
        return redirect(url_for("camps"))
    if end_time <= start_time:
        flash("Camp end time must be after the start time.", "danger")
        return redirect(url_for("camps"))
    if capacity is None or capacity <= 0 or capacity > 10000:
        flash("Capacity must be between 1 and 10,000.", "danger")
        return redirect(url_for("camps"))
    if status not in CAMP_STATUSES:
        status = "upcoming"

    with db_cursor(commit=True) as (_, cursor):
        prefix = f"CMP-{camp_date.year}-"
        code = generate_code(cursor, "camps", "camp_code", prefix, pad=3)
        cursor.execute(
            """
            INSERT INTO camps (camp_code, camp_name, location, camp_date, start_time, end_time, description, capacity, status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (code, camp_name[:150], location[:200], camp_date, start_time, end_time, description, capacity, status),
        )
        log_audit(cursor, "CREATE_CAMP", "camp", code, f"Created camp '{camp_name}' at {location}.")

    flash(f"Health camp '{camp_name}' created ({code}).", "success")
    return redirect(url_for("camps"))


@app.route("/camps/<int:camp_id>/edit", methods=["POST"])
@roles_required("admin", "staff")
def camp_edit(camp_id):
    camp_name = request.form.get("camp_name", "").strip()
    location = request.form.get("location", "").strip()
    camp_date = parse_date(request.form.get("camp_date", ""))
    start_time = parse_time(request.form.get("start_time", ""))
    end_time = parse_time(request.form.get("end_time", ""))
    capacity = safe_int(request.form.get("capacity"), 100)
    status = request.form.get("status", "upcoming").strip()
    description = request.form.get("description", "").strip()

    if not camp_name or not location or not camp_date or not start_time or not end_time:
        flash("All required camp fields must be completed.", "danger")
        return redirect(url_for("camps"))
    if end_time <= start_time:
        flash("End time must be after start time.", "danger")
        return redirect(url_for("camps"))
    if capacity is None or capacity <= 0 or capacity > 10000:
        flash("Capacity must be between 1 and 10,000.", "danger")
        return redirect(url_for("camps"))
    if status not in CAMP_STATUSES:
        status = "upcoming"

    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT camp_code FROM camps WHERE id = %s", (camp_id,))
        existing = cursor.fetchone()
        if not existing:
            abort(404)
        cursor.execute(
            """
            UPDATE camps
            SET camp_name=%s, location=%s, camp_date=%s, start_time=%s, end_time=%s,
                description=%s, capacity=%s, status=%s
            WHERE id=%s
            """,
            (camp_name[:150], location[:200], camp_date, start_time, end_time, description, capacity, status, camp_id),
        )
        log_audit(cursor, "UPDATE_CAMP", "camp", existing["camp_code"], f"Updated camp '{camp_name}' ({status}).")

    flash(f"Health camp '{camp_name}' updated.", "success")
    return redirect(url_for("camps"))


@app.route("/camps/<int:camp_id>/delete", methods=["POST"])
@roles_required("admin")
def camp_delete(camp_id):
    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT camp_code, camp_name FROM camps WHERE id = %s", (camp_id,))
        camp = cursor.fetchone()
        if not camp:
            flash("Camp not found.", "warning")
            return redirect(url_for("camps"))
        cursor.execute("DELETE FROM camps WHERE id = %s", (camp_id,))
        log_audit(cursor, "DELETE_CAMP", "camp", camp["camp_code"], f"Deleted camp '{camp['camp_name']}'.")
    flash(f"Deleted camp '{camp['camp_name']}'.", "info")
    return redirect(url_for("camps"))


# ---------------------------------------------------------------------------
# Appointment Management
# ---------------------------------------------------------------------------
@app.route("/appointments")
@login_required
def appointments():
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()
    camp_id = safe_int(request.args.get("camp_id"))
    appt_date = request.args.get("date", "").strip()

    sql = """
        SELECT a.*,
               p.patient_code, p.full_name AS patient_name, p.phone AS patient_phone,
               d.doctor_code, d.full_name AS doctor_name, d.specialization,
               c.camp_code, c.camp_name, c.location
        FROM appointments a
        JOIN patients p ON p.id = a.patient_id
        JOIN doctors d ON d.id = a.doctor_id
        JOIN camps c ON c.id = a.camp_id
        WHERE 1=1
    """
    params = []
    if q:
        like = f"%{q}%"
        sql += " AND (a.appointment_number LIKE %s OR p.full_name LIKE %s OR p.patient_code LIKE %s OR d.full_name LIKE %s OR c.camp_name LIKE %s)"
        params.extend([like, like, like, like, like])
    if status in APPT_STATUSES:
        sql += " AND a.status = %s"
        params.append(status)
    if camp_id:
        sql += " AND a.camp_id = %s"
        params.append(camp_id)
    if parse_date(appt_date):
        sql += " AND a.appointment_date = %s"
        params.append(appt_date)
    sql += " ORDER BY a.appointment_date DESC, a.appointment_time DESC, a.id DESC"

    with db_cursor() as (_, cursor):
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        cursor.execute("SELECT id, patient_code, full_name FROM patients ORDER BY full_name ASC")
        all_patients = cursor.fetchall()
        cursor.execute("SELECT id, doctor_code, full_name, specialization FROM doctors WHERE status = 'active' ORDER BY full_name ASC")
        all_doctors = cursor.fetchall()
        cursor.execute("SELECT id, camp_code, camp_name, camp_date, status FROM camps WHERE status != 'cancelled' ORDER BY camp_date DESC")
        all_camps = cursor.fetchall()

    return render_template(
        "appointments.html",
        appointments=rows,
        patients=all_patients,
        doctors=all_doctors,
        camps=all_camps,
        q=q,
        status=status,
        camp_id=camp_id,
        appt_date=appt_date,
        appt_statuses=APPT_STATUSES,
    )


def _check_appointment_conflicts(cursor, patient_id, doctor_id, camp_id, appt_date, appt_time, exclude_id=None):
    # Prevent doctor double-booking at the exact same date & time
    params = [doctor_id, appt_date, appt_time]
    sql = """
        SELECT appointment_number FROM appointments
        WHERE doctor_id = %s AND appointment_date = %s AND appointment_time = %s
          AND status IN ('pending', 'confirmed')
    """
    if exclude_id:
        sql += " AND id != %s"
        params.append(exclude_id)
    cursor.execute(sql, params)
    clash = cursor.fetchone()
    if clash:
        return f"Doctor already has an active appointment ({clash['appointment_number']}) at that date and time."

    # Prevent duplicate active booking for same patient in the same camp & date
    params2 = [patient_id, camp_id, appt_date]
    sql2 = """
        SELECT appointment_number FROM appointments
        WHERE patient_id = %s AND camp_id = %s AND appointment_date = %s
          AND status IN ('pending', 'confirmed')
    """
    if exclude_id:
        sql2 += " AND id != %s"
        params2.append(exclude_id)
    cursor.execute(sql2, params2)
    dup = cursor.fetchone()
    if dup:
        return f"This patient already has an active appointment ({dup['appointment_number']}) for that camp on the same date."

    # Check camp capacity (only when adding a new active appointment)
    if not exclude_id:
        cursor.execute(
            """
            SELECT c.capacity,
                   (SELECT COUNT(*) FROM appointments a WHERE a.camp_id = c.id AND a.status != 'cancelled') AS booked
            FROM camps c WHERE c.id = %s
            """,
            (camp_id,),
        )
        cap_row = cursor.fetchone()
        if cap_row and int(cap_row["booked"]) >= int(cap_row["capacity"]):
            return "Selected health camp has reached its maximum booking capacity."
    return None


@app.route("/appointments/add", methods=["POST"])
@login_required
def appointment_add():
    patient_id = safe_int(request.form.get("patient_id"))
    doctor_id = safe_int(request.form.get("doctor_id"))
    camp_id = safe_int(request.form.get("camp_id"))
    appt_date = parse_date(request.form.get("appointment_date", ""))
    appt_time = parse_time(request.form.get("appointment_time", ""))
    status = request.form.get("status", "pending").strip()
    reason = request.form.get("reason", "").strip()
    notes = request.form.get("notes", "").strip()

    if not patient_id or not doctor_id or not camp_id or not appt_date or not appt_time:
        flash("Patient, doctor, health camp, date, and time are all required.", "danger")
        return redirect(url_for("appointments"))
    if status not in APPT_STATUSES:
        status = "pending"

    with db_cursor(commit=True) as (_, cursor):
        if status in ("pending", "confirmed"):
            conflict = _check_appointment_conflicts(cursor, patient_id, doctor_id, camp_id, appt_date, appt_time)
            if conflict:
                flash(conflict, "warning")
                return redirect(url_for("appointments"))

        number = generate_code(cursor, "appointments", "appointment_number", f"APT-{appt_date.year}-", pad=4)
        cursor.execute(
            """
            INSERT INTO appointments (
                appointment_number, patient_id, doctor_id, camp_id,
                appointment_date, appointment_time, status, reason, notes, created_by
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (number, patient_id, doctor_id, camp_id, appt_date, appt_time, status, reason[:255], notes, session.get("user_id")),
        )
        log_audit(cursor, "CREATE_APPOINTMENT", "appointment", number, f"Booked appointment {number} ({status}).")

    flash(f"Appointment {number} booked successfully.", "success")
    return redirect(url_for("appointments"))


@app.route("/appointments/<int:appt_id>/edit", methods=["POST"])
@login_required
def appointment_edit(appt_id):
    patient_id = safe_int(request.form.get("patient_id"))
    doctor_id = safe_int(request.form.get("doctor_id"))
    camp_id = safe_int(request.form.get("camp_id"))
    appt_date = parse_date(request.form.get("appointment_date", ""))
    appt_time = parse_time(request.form.get("appointment_time", ""))
    status = request.form.get("status", "pending").strip()
    reason = request.form.get("reason", "").strip()
    notes = request.form.get("notes", "").strip()

    if not patient_id or not doctor_id or not camp_id or not appt_date or not appt_time:
        flash("All required appointment fields must be provided.", "danger")
        return redirect(url_for("appointments"))
    if status not in APPT_STATUSES:
        status = "pending"

    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT appointment_number FROM appointments WHERE id = %s", (appt_id,))
        existing = cursor.fetchone()
        if not existing:
            abort(404)
        if status in ("pending", "confirmed"):
            conflict = _check_appointment_conflicts(cursor, patient_id, doctor_id, camp_id, appt_date, appt_time, exclude_id=appt_id)
            if conflict:
                flash(conflict, "warning")
                return redirect(url_for("appointments"))
        cursor.execute(
            """
            UPDATE appointments
            SET patient_id=%s, doctor_id=%s, camp_id=%s, appointment_date=%s, appointment_time=%s,
                status=%s, reason=%s, notes=%s
            WHERE id=%s
            """,
            (patient_id, doctor_id, camp_id, appt_date, appt_time, status, reason[:255], notes, appt_id),
        )
        log_audit(cursor, "UPDATE_APPOINTMENT", "appointment", existing["appointment_number"], f"Updated status to {status}.")

    flash(f"Appointment {existing['appointment_number']} updated.", "success")
    return redirect(url_for("appointments"))


@app.route("/appointments/<int:appt_id>/status", methods=["POST"])
@login_required
def appointment_status(appt_id):
    new_status = request.form.get("status", "").strip()
    if new_status not in APPT_STATUSES:
        flash("Invalid appointment status.", "danger")
        return redirect(url_for("appointments"))

    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT appointment_number FROM appointments WHERE id = %s", (appt_id,))
        existing = cursor.fetchone()
        if not existing:
            abort(404)
        cursor.execute("UPDATE appointments SET status=%s WHERE id=%s", (new_status, appt_id))
        log_audit(cursor, "STATUS_APPOINTMENT", "appointment", existing["appointment_number"], f"Changed status to {new_status}.")

    flash(f"Appointment {existing['appointment_number']} marked as {new_status}.", "info")
    return redirect(request.referrer or url_for("appointments"))


@app.route("/appointments/<int:appt_id>/delete", methods=["POST"])
@roles_required("admin")
def appointment_delete(appt_id):
    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT appointment_number FROM appointments WHERE id = %s", (appt_id,))
        existing = cursor.fetchone()
        if not existing:
            flash("Appointment not found.", "warning")
            return redirect(url_for("appointments"))
        cursor.execute("DELETE FROM appointments WHERE id = %s", (appt_id,))
        log_audit(cursor, "DELETE_APPOINTMENT", "appointment", existing["appointment_number"], "Deleted appointment.")
    flash(f"Deleted appointment {existing['appointment_number']}.", "info")
    return redirect(url_for("appointments"))


# ---------------------------------------------------------------------------
# Digital Health Records
# ---------------------------------------------------------------------------
@app.route("/records")
@login_required
def records():
    q = request.args.get("q", "").strip()
    camp_id = safe_int(request.args.get("camp_id"))
    doctor_id = safe_int(request.args.get("doctor_id"))
    exam_date = request.args.get("date", "").strip()

    sql = """
        SELECT hr.*,
               p.patient_code, p.full_name AS patient_name, p.age, p.gender, p.blood_group, p.phone AS patient_phone,
               d.full_name AS doctor_name, d.specialization,
               c.camp_name, c.location
        FROM health_records hr
        JOIN patients p ON p.id = hr.patient_id
        LEFT JOIN doctors d ON d.id = hr.doctor_id
        LEFT JOIN camps c ON c.id = hr.camp_id
        WHERE 1=1
    """
    params = []
    if q:
        like = f"%{q}%"
        sql += " AND (hr.record_code LIKE %s OR p.full_name LIKE %s OR p.patient_code LIKE %s OR hr.diagnosis LIKE %s OR hr.symptoms LIKE %s)"
        params.extend([like, like, like, like, like])
    if camp_id:
        sql += " AND hr.camp_id = %s"
        params.append(camp_id)
    if doctor_id:
        sql += " AND hr.doctor_id = %s"
        params.append(doctor_id)
    if parse_date(exam_date):
        sql += " AND hr.exam_date = %s"
        params.append(exam_date)
    sql += " ORDER BY hr.exam_date DESC, hr.id DESC"

    with db_cursor() as (_, cursor):
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        cursor.execute("SELECT id, patient_code, full_name FROM patients ORDER BY full_name ASC")
        all_patients = cursor.fetchall()
        cursor.execute("SELECT id, full_name, specialization FROM doctors ORDER BY full_name ASC")
        all_doctors = cursor.fetchall()
        cursor.execute("SELECT id, camp_name, camp_date FROM camps ORDER BY camp_date DESC")
        all_camps = cursor.fetchall()

    return render_template(
        "records.html",
        records=rows,
        patients=all_patients,
        doctors=all_doctors,
        camps=all_camps,
        q=q,
        camp_id=camp_id,
        doctor_id=doctor_id,
        exam_date=exam_date,
    )


@app.route("/records/add", methods=["POST"])
@roles_required("admin", "doctor")
def record_add():
    patient_id = safe_int(request.form.get("patient_id"))
    doctor_id = safe_int(request.form.get("doctor_id"))
    camp_id = safe_int(request.form.get("camp_id"))
    appointment_id = safe_int(request.form.get("appointment_id"))
    exam_date = parse_date(request.form.get("exam_date", "")) or date.today()
    symptoms = request.form.get("symptoms", "").strip()
    diagnosis = request.form.get("diagnosis", "").strip()
    blood_pressure = request.form.get("blood_pressure", "").strip()
    temperature_c = safe_float(request.form.get("temperature_c"))
    weight_kg = safe_float(request.form.get("weight_kg"))
    height_cm = safe_float(request.form.get("height_cm"))
    prescription = request.form.get("prescription", "").strip()
    treatment_notes = request.form.get("treatment_notes", "").strip()

    if not patient_id or not symptoms or not diagnosis:
        flash("Patient, symptoms, and diagnosis are required.", "danger")
        return redirect(url_for("records"))

    with db_cursor(commit=True) as (_, cursor):
        code = generate_code(cursor, "health_records", "record_code", f"REC-{exam_date.year}-", pad=4)
        cursor.execute(
            """
            INSERT INTO health_records (
                record_code, patient_id, doctor_id, camp_id, appointment_id, exam_date,
                symptoms, diagnosis, blood_pressure, temperature_c, weight_kg, height_cm,
                prescription, treatment_notes, created_by
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                code, patient_id, doctor_id, camp_id, appointment_id, exam_date,
                symptoms, diagnosis, blood_pressure[:25], temperature_c, weight_kg, height_cm,
                prescription, treatment_notes, session.get("user_id"),
            ),
        )
        if appointment_id:
            cursor.execute("UPDATE appointments SET status = 'completed' WHERE id = %s", (appointment_id,))
        log_audit(cursor, "CREATE_RECORD", "health_record", code, f"Created health record for patient ID {patient_id}.")

    flash(f"Digital health record {code} saved.", "success")
    return redirect(url_for("records"))


@app.route("/records/<int:record_id>/edit", methods=["POST"])
@roles_required("admin", "doctor")
def record_edit(record_id):
    doctor_id = safe_int(request.form.get("doctor_id"))
    camp_id = safe_int(request.form.get("camp_id"))
    exam_date = parse_date(request.form.get("exam_date", "")) or date.today()
    symptoms = request.form.get("symptoms", "").strip()
    diagnosis = request.form.get("diagnosis", "").strip()
    blood_pressure = request.form.get("blood_pressure", "").strip()
    temperature_c = safe_float(request.form.get("temperature_c"))
    weight_kg = safe_float(request.form.get("weight_kg"))
    height_cm = safe_float(request.form.get("height_cm"))
    prescription = request.form.get("prescription", "").strip()
    treatment_notes = request.form.get("treatment_notes", "").strip()

    if not symptoms or not diagnosis:
        flash("Symptoms and diagnosis cannot be empty.", "danger")
        return redirect(url_for("records"))

    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT record_code FROM health_records WHERE id = %s", (record_id,))
        existing = cursor.fetchone()
        if not existing:
            abort(404)
        cursor.execute(
            """
            UPDATE health_records
            SET doctor_id=%s, camp_id=%s, exam_date=%s, symptoms=%s, diagnosis=%s,
                blood_pressure=%s, temperature_c=%s, weight_kg=%s, height_cm=%s,
                prescription=%s, treatment_notes=%s
            WHERE id=%s
            """,
            (
                doctor_id, camp_id, exam_date, symptoms, diagnosis,
                blood_pressure[:25], temperature_c, weight_kg, height_cm,
                prescription, treatment_notes, record_id,
            ),
        )
        log_audit(cursor, "UPDATE_RECORD", "health_record", existing["record_code"], "Updated clinical record.")

    flash(f"Health record {existing['record_code']} updated.", "success")
    return redirect(url_for("records"))


@app.route("/records/<int:record_id>/delete", methods=["POST"])
@roles_required("admin")
def record_delete(record_id):
    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT record_code FROM health_records WHERE id = %s", (record_id,))
        existing = cursor.fetchone()
        if not existing:
            flash("Health record not found.", "warning")
            return redirect(url_for("records"))
        cursor.execute("DELETE FROM health_records WHERE id = %s", (record_id,))
        log_audit(cursor, "DELETE_RECORD", "health_record", existing["record_code"], "Deleted health record.")
    flash(f"Deleted health record {existing['record_code']}.", "info")
    return redirect(url_for("records"))


# ---------------------------------------------------------------------------
# Medicine Inventory Management
# ---------------------------------------------------------------------------
@app.route("/medicines")
@login_required
def medicines():
    q = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()
    alert = request.args.get("alert", "").strip()

    sql = "SELECT * FROM medicines WHERE 1=1"
    params = []
    if q:
        like = f"%{q}%"
        sql += " AND (name LIKE %s OR medicine_code LIKE %s OR batch_number LIKE %s OR manufacturer LIKE %s)"
        params.extend([like, like, like, like])
    if category:
        sql += " AND category = %s"
        params.append(category)
    if alert == "low":
        sql += " AND quantity_in_stock <= min_stock_level AND expiry_date >= CURDATE()"
    elif alert == "expired":
        sql += " AND expiry_date < CURDATE()"
    elif alert == "expiring":
        sql += " AND expiry_date >= CURDATE() AND expiry_date <= DATE_ADD(CURDATE(), INTERVAL 60 DAY)"
    sql += " ORDER BY (expiry_date < CURDATE()) DESC, (quantity_in_stock <= min_stock_level) DESC, name ASC"

    with db_cursor() as (_, cursor):
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        cursor.execute("SELECT DISTINCT category FROM medicines ORDER BY category ASC")
        categories = [r["category"] for r in cursor.fetchall()]
        cursor.execute(
            """
            SELECT COUNT(*) AS total_items,
                   COALESCE(SUM(CASE WHEN expiry_date >= CURDATE() THEN quantity_in_stock ELSE 0 END), 0) AS total_units,
                   COALESCE(SUM(CASE WHEN expiry_date >= CURDATE() THEN quantity_in_stock * unit_price ELSE 0 END), 0) AS inventory_value,
                   SUM(CASE WHEN quantity_in_stock <= min_stock_level AND expiry_date >= CURDATE() THEN 1 ELSE 0 END) AS low_cnt,
                   SUM(CASE WHEN expiry_date < CURDATE() THEN 1 ELSE 0 END) AS exp_cnt
            FROM medicines
            """
        )
        inv_stats = cursor.fetchone()
        cursor.execute(
            """
            SELECT sm.*, m.name AS medicine_name, m.unit, u.full_name AS user_name
            FROM medicine_stock_movements sm
            JOIN medicines m ON m.id = sm.medicine_id
            LEFT JOIN users u ON u.id = sm.performed_by
            ORDER BY sm.created_at DESC, sm.id DESC
            LIMIT 10
            """
        )
        movements = cursor.fetchall()

    return render_template(
        "medicines.html",
        medicines=rows,
        categories=categories,
        inv_stats=inv_stats,
        movements=movements,
        q=q,
        category=category,
        alert=alert,
        today=date.today(),
    )


@app.route("/medicines/add", methods=["POST"])
@roles_required("admin", "staff")
def medicine_add():
    name = request.form.get("name", "").strip()
    category = request.form.get("category", "").strip()
    manufacturer = request.form.get("manufacturer", "").strip()
    batch_number = request.form.get("batch_number", "").strip().upper()
    expiry_date = parse_date(request.form.get("expiry_date", ""))
    quantity = safe_int(request.form.get("quantity_in_stock"), 0)
    min_stock = safe_int(request.form.get("min_stock_level"), 25)
    unit = request.form.get("unit", "tablets").strip() or "tablets"
    unit_price = safe_float(request.form.get("unit_price"), 0.0)

    if not name or not category or not manufacturer or not batch_number or not expiry_date:
        flash("Medicine name, category, manufacturer, batch number, and expiry date are required.", "danger")
        return redirect(url_for("medicines"))
    if quantity is None or quantity < 0 or min_stock is None or min_stock < 0 or unit_price is None or unit_price < 0:
        flash("Quantities and price must be non-negative values.", "danger")
        return redirect(url_for("medicines"))

    try:
        with db_cursor(commit=True) as (_, cursor):
            code = generate_code(cursor, "medicines", "medicine_code", "MED-", pad=4)
            cursor.execute(
                """
                INSERT INTO medicines (
                    medicine_code, name, category, manufacturer, batch_number,
                    expiry_date, quantity_in_stock, min_stock_level, unit, unit_price
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (code, name[:150], category[:80], manufacturer[:120], batch_number[:60], expiry_date, quantity, min_stock, unit[:30], unit_price),
            )
            med_id = cursor.lastrowid
            if quantity > 0:
                cursor.execute(
                    """
                    INSERT INTO medicine_stock_movements (medicine_id, movement_type, quantity, previous_stock, new_stock, reason, performed_by)
                    VALUES (%s, 'stock_in', %s, 0, %s, 'Initial batch stock entry', %s)
                    """,
                    (med_id, quantity, quantity, session.get("user_id")),
                )
            log_audit(cursor, "CREATE_MEDICINE", "medicine", code, f"Added {name} (batch {batch_number}, qty {quantity}).")
        flash(f"Added medicine '{name}' ({code}) to inventory.", "success")
    except mysql.connector.IntegrityError:
        flash(f"Batch number '{batch_number}' already exists in inventory.", "danger")

    return redirect(url_for("medicines"))


@app.route("/medicines/<int:med_id>/edit", methods=["POST"])
@roles_required("admin", "staff")
def medicine_edit(med_id):
    name = request.form.get("name", "").strip()
    category = request.form.get("category", "").strip()
    manufacturer = request.form.get("manufacturer", "").strip()
    batch_number = request.form.get("batch_number", "").strip().upper()
    expiry_date = parse_date(request.form.get("expiry_date", ""))
    min_stock = safe_int(request.form.get("min_stock_level"), 25)
    unit = request.form.get("unit", "tablets").strip() or "tablets"
    unit_price = safe_float(request.form.get("unit_price"), 0.0)

    if not name or not category or not manufacturer or not batch_number or not expiry_date:
        flash("Please complete all required medicine fields.", "danger")
        return redirect(url_for("medicines"))
    if min_stock is None or min_stock < 0 or unit_price is None or unit_price < 0:
        flash("Minimum stock level and unit price must be non-negative.", "danger")
        return redirect(url_for("medicines"))

    try:
        with db_cursor(commit=True) as (_, cursor):
            cursor.execute("SELECT medicine_code FROM medicines WHERE id = %s", (med_id,))
            existing = cursor.fetchone()
            if not existing:
                abort(404)
            cursor.execute(
                """
                UPDATE medicines
                SET name=%s, category=%s, manufacturer=%s, batch_number=%s, expiry_date=%s,
                    min_stock_level=%s, unit=%s, unit_price=%s
                WHERE id=%s
                """,
                (name[:150], category[:80], manufacturer[:120], batch_number[:60], expiry_date, min_stock, unit[:30], unit_price, med_id),
            )
            log_audit(cursor, "UPDATE_MEDICINE", "medicine", existing["medicine_code"], f"Updated metadata for {name}.")
        flash(f"Updated medicine '{name}'.", "success")
    except mysql.connector.IntegrityError:
        flash(f"Batch number '{batch_number}' is already used by another medicine.", "danger")

    return redirect(url_for("medicines"))


@app.route("/medicines/<int:med_id>/adjust", methods=["POST"])
@roles_required("admin", "staff")
def medicine_adjust(med_id):
    movement_type = request.form.get("movement_type", "").strip()
    qty = safe_int(request.form.get("quantity"))
    reason = request.form.get("reason", "").strip() or ("Manual stock-in" if movement_type == "stock_in" else "Manual stock-out")

    if movement_type not in ("stock_in", "stock_out") or qty is None or qty <= 0:
        flash("Select a valid movement type and positive quantity.", "danger")
        return redirect(url_for("medicines"))

    with db_cursor(commit=True) as (_, cursor):
        cursor.execute(
            "SELECT medicine_code, name, quantity_in_stock FROM medicines WHERE id = %s FOR UPDATE",
            (med_id,),
        )
        med = cursor.fetchone()
        if not med:
            abort(404)
        prev_qty = int(med["quantity_in_stock"])
        if movement_type == "stock_out" and qty > prev_qty:
            flash(f"Cannot remove {qty} units of {med['name']}. Only {prev_qty} available.", "danger")
            return redirect(url_for("medicines"))

        new_qty = prev_qty + qty if movement_type == "stock_in" else prev_qty - qty
        cursor.execute("UPDATE medicines SET quantity_in_stock = %s WHERE id = %s", (new_qty, med_id))
        cursor.execute(
            """
            INSERT INTO medicine_stock_movements (medicine_id, movement_type, quantity, previous_stock, new_stock, reason, performed_by)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (med_id, movement_type, qty, prev_qty, new_qty, reason[:255], session.get("user_id")),
        )
        log_audit(
            cursor,
            "STOCK_IN" if movement_type == "stock_in" else "STOCK_OUT",
            "medicine",
            med["medicine_code"],
            f"{med['name']}: {prev_qty} -> {new_qty} ({reason}).",
        )

    verb = "added to" if movement_type == "stock_in" else "deducted from"
    flash(f"{qty} units {verb} {med['name']} (new stock: {new_qty}).", "success")
    return redirect(url_for("medicines"))


@app.route("/medicines/<int:med_id>/delete", methods=["POST"])
@roles_required("admin")
def medicine_delete(med_id):
    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT medicine_code, name FROM medicines WHERE id = %s", (med_id,))
        med = cursor.fetchone()
        if not med:
            flash("Medicine not found.", "warning")
            return redirect(url_for("medicines"))
        cursor.execute("SELECT COUNT(*) AS cnt FROM medicine_distributions WHERE medicine_id = %s", (med_id,))
        if cursor.fetchone()["cnt"] > 0:
            flash(f"Cannot delete {med['name']} because patient distribution history exists for this batch.", "warning")
            return redirect(url_for("medicines"))
        cursor.execute("DELETE FROM medicines WHERE id = %s", (med_id,))
        log_audit(cursor, "DELETE_MEDICINE", "medicine", med["medicine_code"], f"Deleted medicine {med['name']}.")
    flash(f"Deleted medicine {med['name']}.", "info")
    return redirect(url_for("medicines"))


# ---------------------------------------------------------------------------
# Medicine Distribution
# ---------------------------------------------------------------------------
@app.route("/medicine-distribution")
@login_required
def medicine_distribution():
    q = request.args.get("q", "").strip()
    camp_id = safe_int(request.args.get("camp_id"))
    dist_date = request.args.get("date", "").strip()

    sql = """
        SELECT md.*,
               m.medicine_code, m.name AS medicine_name, m.batch_number, m.unit,
               p.patient_code, p.full_name AS patient_name,
               c.camp_name,
               u.full_name AS issued_by_name
        FROM medicine_distributions md
        JOIN medicines m ON m.id = md.medicine_id
        JOIN patients p ON p.id = md.patient_id
        LEFT JOIN camps c ON c.id = md.camp_id
        LEFT JOIN users u ON u.id = md.distributed_by
        WHERE 1=1
    """
    params = []
    if q:
        like = f"%{q}%"
        sql += " AND (md.distribution_code LIKE %s OR m.name LIKE %s OR p.full_name LIKE %s OR p.patient_code LIKE %s)"
        params.extend([like, like, like, like])
    if camp_id:
        sql += " AND md.camp_id = %s"
        params.append(camp_id)
    if parse_date(dist_date):
        sql += " AND DATE(md.distributed_at) = %s"
        params.append(dist_date)
    sql += " ORDER BY md.distributed_at DESC, md.id DESC"

    with db_cursor() as (_, cursor):
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        cursor.execute(
            """
            SELECT id, medicine_code, name, batch_number, expiry_date, quantity_in_stock, unit, unit_price
            FROM medicines
            WHERE expiry_date >= CURDATE() AND quantity_in_stock > 0
            ORDER BY name ASC
            """
        )
        available_medicines = cursor.fetchall()
        cursor.execute(
            "SELECT name, batch_number, expiry_date, quantity_in_stock, unit FROM medicines WHERE expiry_date < CURDATE() ORDER BY expiry_date ASC"
        )
        expired_blocked = cursor.fetchall()
        cursor.execute("SELECT id, patient_code, full_name FROM patients ORDER BY full_name ASC")
        all_patients = cursor.fetchall()
        cursor.execute("SELECT id, camp_name, camp_date FROM camps ORDER BY camp_date DESC")
        all_camps = cursor.fetchall()

    return render_template(
        "medicine_distribution.html",
        distributions=rows,
        available_medicines=available_medicines,
        expired_blocked=expired_blocked,
        patients=all_patients,
        camps=all_camps,
        q=q,
        camp_id=camp_id,
        dist_date=dist_date,
    )


@app.route("/medicine-distribution/add", methods=["POST"])
@login_required
def medicine_distribute():
    medicine_id = safe_int(request.form.get("medicine_id"))
    patient_id = safe_int(request.form.get("patient_id"))
    camp_id = safe_int(request.form.get("camp_id"))
    qty = safe_int(request.form.get("quantity_issued"))
    notes = request.form.get("notes", "").strip()

    if not medicine_id or not patient_id or qty is None or qty <= 0:
        flash("Please select a valid medicine, patient, and positive quantity.", "danger")
        return redirect(url_for("medicine_distribution"))

    with db_cursor(commit=True) as (_, cursor):
        cursor.execute(
            """
            SELECT id, medicine_code, name, batch_number, expiry_date, quantity_in_stock, unit, unit_price
            FROM medicines WHERE id = %s FOR UPDATE
            """,
            (medicine_id,),
        )
        med = cursor.fetchone()
        if not med:
            flash("Selected medicine was not found.", "danger")
            return redirect(url_for("medicine_distribution"))

        # Strict safety checks: prevent expired distribution & overselling
        if med["expiry_date"] < date.today():
            flash(f"Blocked: {med['name']} (Batch {med['batch_number']}) expired on {med['expiry_date']}.", "danger")
            return redirect(url_for("medicine_distribution"))

        prev_stock = int(med["quantity_in_stock"])
        if qty > prev_stock:
            flash(
                f"Insufficient stock for {med['name']}. Requested {qty} {med['unit']}, only {prev_stock} available.",
                "danger",
            )
            return redirect(url_for("medicine_distribution"))

        cursor.execute("SELECT patient_code, full_name FROM patients WHERE id = %s", (patient_id,))
        patient = cursor.fetchone()
        if not patient:
            flash("Selected patient was not found.", "danger")
            return redirect(url_for("medicine_distribution"))

        new_stock = prev_stock - qty
        unit_price = float(med["unit_price"])
        total_amount = round(unit_price * qty, 2)
        dist_code = generate_code(cursor, "medicine_distributions", "distribution_code", f"DST-{date.today().year}-", pad=4)

        cursor.execute("UPDATE medicines SET quantity_in_stock = %s WHERE id = %s", (new_stock, medicine_id))
        cursor.execute(
            """
            INSERT INTO medicine_distributions (
                distribution_code, medicine_id, patient_id, camp_id,
                quantity_issued, unit_price, total_amount, notes, distributed_by
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (dist_code, medicine_id, patient_id, camp_id, qty, unit_price, total_amount, notes[:255], session.get("user_id")),
        )
        cursor.execute(
            """
            INSERT INTO medicine_stock_movements (medicine_id, movement_type, quantity, previous_stock, new_stock, reason, performed_by)
            VALUES (%s, 'distribution', %s, %s, %s, %s, %s)
            """,
            (medicine_id, qty, prev_stock, new_stock, f"Issued to {patient['patient_code']} ({dist_code})", session.get("user_id")),
        )
        log_audit(
            cursor,
            "DISTRIBUTE_MEDICINE",
            "medicine_distribution",
            dist_code,
            f"Issued {qty} {med['unit']} of {med['name']} to {patient['full_name']} ({patient['patient_code']}).",
        )

    flash(f"Issued {qty} {med['unit']} of {med['name']} to {patient['full_name']} ({dist_code}). Stock updated to {new_stock}.", "success")
    return redirect(url_for("medicine_distribution"))


# ---------------------------------------------------------------------------
# Reports & Analytics + CSV Exports
# ---------------------------------------------------------------------------
def _fetch_report_data(cursor, report_type: str, date_from: str, date_to: str):
    d_from = parse_date(date_from)
    d_to = parse_date(date_to)

    if report_type == "patients":
        sql = "SELECT patient_code, full_name, age, gender, blood_group, phone, email, created_at FROM patients WHERE 1=1"
        params = []
        if d_from:
            sql += " AND DATE(created_at) >= %s"
            params.append(d_from)
        if d_to:
            sql += " AND DATE(created_at) <= %s"
            params.append(d_to)
        sql += " ORDER BY created_at DESC"
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        headers = ["Patient ID", "Full Name", "Age", "Gender", "Blood Group", "Phone", "Email", "Registered On"]
        csv_rows = [[r["patient_code"], r["full_name"], r["age"], r["gender"], r["blood_group"], r["phone"], r["email"] or "", r["created_at"]] for r in rows]
        return headers, rows, csv_rows

    if report_type == "doctors":
        sql = """
            SELECT d.doctor_code, d.full_name, d.specialization, d.qualification, d.phone, d.email,
                   d.availability, d.status, COALESCE(c.camp_name, 'Unassigned') AS camp_name,
                   (SELECT COUNT(*) FROM appointments a WHERE a.doctor_id = d.id) AS total_appts
            FROM doctors d
            LEFT JOIN camps c ON c.id = d.assigned_camp_id
            ORDER BY d.full_name ASC
        """
        cursor.execute(sql)
        rows = cursor.fetchall()
        headers = ["Doctor ID", "Doctor Name", "Specialization", "Qualification", "Phone", "Email", "Availability", "Assigned Camp", "Appointments", "Status"]
        csv_rows = [[r["doctor_code"], r["full_name"], r["specialization"], r["qualification"], r["phone"], r["email"] or "", r["availability"], r["camp_name"], r["total_appts"], r["status"]] for r in rows]
        return headers, rows, csv_rows

    if report_type == "camps":
        sql = """
            SELECT c.camp_code, c.camp_name, c.location, c.camp_date, c.start_time, c.end_time,
                   c.capacity, c.status,
                   (SELECT COUNT(*) FROM appointments a WHERE a.camp_id = c.id AND a.status != 'cancelled') AS booked_count
            FROM camps c WHERE 1=1
        """
        params = []
        if d_from:
            sql += " AND c.camp_date >= %s"
            params.append(d_from)
        if d_to:
            sql += " AND c.camp_date <= %s"
            params.append(d_to)
        sql += " ORDER BY c.camp_date DESC"
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        headers = ["Camp ID", "Camp Name", "Location", "Date", "Start", "End", "Booked", "Capacity", "Status"]
        csv_rows = [[r["camp_code"], r["camp_name"], r["location"], r["camp_date"], format_time_str(r["start_time"]), format_time_str(r["end_time"]), r["booked_count"], r["capacity"], r["status"]] for r in rows]
        return headers, rows, csv_rows

    if report_type == "appointments":
        sql = """
            SELECT a.appointment_number, a.appointment_date, a.appointment_time, a.status, a.reason,
                   p.patient_code, p.full_name AS patient_name,
                   d.full_name AS doctor_name,
                   c.camp_name
            FROM appointments a
            JOIN patients p ON p.id = a.patient_id
            JOIN doctors d ON d.id = a.doctor_id
            JOIN camps c ON c.id = a.camp_id
            WHERE 1=1
        """
        params = []
        if d_from:
            sql += " AND a.appointment_date >= %s"
            params.append(d_from)
        if d_to:
            sql += " AND a.appointment_date <= %s"
            params.append(d_to)
        sql += " ORDER BY a.appointment_date DESC, a.appointment_time DESC"
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        headers = ["Appointment No", "Date", "Time", "Patient ID", "Patient", "Doctor", "Health Camp", "Status", "Reason"]
        csv_rows = [[r["appointment_number"], r["appointment_date"], format_time_str(r["appointment_time"]), r["patient_code"], r["patient_name"], r["doctor_name"], r["camp_name"], r["status"], r["reason"] or ""] for r in rows]
        return headers, rows, csv_rows

    if report_type == "medicines":
        sql = """
            SELECT medicine_code, name, category, manufacturer, batch_number, expiry_date,
                   quantity_in_stock, min_stock_level, unit, unit_price,
                   (quantity_in_stock * unit_price) AS stock_value,
                   CASE
                     WHEN expiry_date < CURDATE() THEN 'Expired'
                     WHEN quantity_in_stock <= min_stock_level THEN 'Low Stock'
                     ELSE 'Healthy'
                   END AS stock_status
            FROM medicines
            ORDER BY expiry_date ASC, name ASC
        """
        cursor.execute(sql)
        rows = cursor.fetchall()
        headers = ["Medicine ID", "Name", "Category", "Manufacturer", "Batch", "Expiry Date", "In Stock", "Min Level", "Unit", "Unit Price", "Total Value", "Status"]
        csv_rows = [[r["medicine_code"], r["name"], r["category"], r["manufacturer"], r["batch_number"], r["expiry_date"], r["quantity_in_stock"], r["min_stock_level"], r["unit"], r["unit_price"], r["stock_value"], r["stock_status"]] for r in rows]
        return headers, rows, csv_rows

    if report_type == "distributions":
        sql = """
            SELECT md.distribution_code, md.distributed_at, md.quantity_issued, md.unit_price, md.total_amount,
                   m.name AS medicine_name, m.unit,
                   p.patient_code, p.full_name AS patient_name,
                   COALESCE(c.camp_name, 'Direct') AS camp_name
            FROM medicine_distributions md
            JOIN medicines m ON m.id = md.medicine_id
            JOIN patients p ON p.id = md.patient_id
            LEFT JOIN camps c ON c.id = md.camp_id
            WHERE 1=1
        """
        params = []
        if d_from:
            sql += " AND DATE(md.distributed_at) >= %s"
            params.append(d_from)
        if d_to:
            sql += " AND DATE(md.distributed_at) <= %s"
            params.append(d_to)
        sql += " ORDER BY md.distributed_at DESC"
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        headers = ["Distribution ID", "Issued On", "Medicine", "Patient ID", "Patient", "Camp", "Quantity", "Unit", "Unit Price", "Total Amount"]
        csv_rows = [[r["distribution_code"], r["distributed_at"], r["medicine_name"], r["patient_code"], r["patient_name"], r["camp_name"], r["quantity_issued"], r["unit"], r["unit_price"], r["total_amount"]] for r in rows]
        return headers, rows, csv_rows

    # Default: monthly summary
    cursor.execute(
        """
        SELECT DATE_FORMAT(m_date, '%Y-%m') AS ym,
               DATE_FORMAT(m_date, '%b %Y') AS month_label,
               SUM(patients_cnt) AS patients_cnt,
               SUM(camps_cnt) AS camps_cnt,
               SUM(appts_cnt) AS appts_cnt,
               SUM(dist_units) AS dist_units
        FROM (
            SELECT DATE(created_at) AS m_date, 1 AS patients_cnt, 0 AS camps_cnt, 0 AS appts_cnt, 0 AS dist_units FROM patients
            UNION ALL
            SELECT camp_date AS m_date, 0, 1, 0, 0 FROM camps
            UNION ALL
            SELECT appointment_date AS m_date, 0, 0, 1, 0 FROM appointments WHERE status != 'cancelled'
            UNION ALL
            SELECT DATE(distributed_at) AS m_date, 0, 0, 0, quantity_issued FROM medicine_distributions
        ) combined
        WHERE m_date IS NOT NULL
          AND (%s IS NULL OR m_date >= %s)
          AND (%s IS NULL OR m_date <= %s)
        GROUP BY ym, month_label
        ORDER BY ym ASC
        """,
        (d_from, d_from, d_to, d_to),
    )
    rows = cursor.fetchall()
    headers = ["Month", "New Patients", "Health Camps", "Active Appointments", "Medicine Units Issued"]
    csv_rows = [[r["month_label"], int(r["patients_cnt"]), int(r["camps_cnt"]), int(r["appts_cnt"]), int(r["dist_units"])] for r in rows]
    return headers, rows, csv_rows


@app.route("/reports")
@login_required
def reports():
    report_type = request.args.get("type", "monthly").strip()
    valid_types = ("monthly", "patients", "doctors", "camps", "appointments", "medicines", "distributions")
    if report_type not in valid_types:
        report_type = "monthly"
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()

    with db_cursor() as (_, cursor):
        headers, rows, _ = _fetch_report_data(cursor, report_type, date_from, date_to)
        _, monthly_rows, _ = _fetch_report_data(cursor, "monthly", date_from, date_to)

        cursor.execute("SELECT COUNT(*) AS cnt FROM patients")
        total_patients = int(cursor.fetchone()["cnt"])
        cursor.execute("SELECT COUNT(*) AS cnt FROM doctors")
        total_doctors = int(cursor.fetchone()["cnt"])
        cursor.execute("SELECT COUNT(*) AS cnt FROM camps")
        total_camps = int(cursor.fetchone()["cnt"])
        cursor.execute("SELECT COALESCE(SUM(total_amount), 0) AS amt, COALESCE(SUM(quantity_issued), 0) AS units FROM medicine_distributions")
        dist_sum = cursor.fetchone()

    chart_data = {
        "labels": [r["month_label"] for r in monthly_rows],
        "patients": [int(r["patients_cnt"]) for r in monthly_rows],
        "camps": [int(r["camps_cnt"]) for r in monthly_rows],
        "appointments": [int(r["appts_cnt"]) for r in monthly_rows],
        "units": [int(r["dist_units"]) for r in monthly_rows],
    }

    return render_template(
        "reports.html",
        report_type=report_type,
        date_from=date_from,
        date_to=date_to,
        headers=headers,
        rows=rows,
        chart_data=chart_data,
        totals={
            "patients": total_patients,
            "doctors": total_doctors,
            "camps": total_camps,
            "dist_units": int(dist_sum["units"] or 0),
            "dist_value": float(dist_sum["amt"] or 0.0),
        },
        generated_at=datetime.now().strftime("%d %b %Y, %H:%M"),
    )


@app.route("/reports/export/<report_type>")
@login_required
def export_report(report_type):
    valid_types = ("monthly", "patients", "doctors", "camps", "appointments", "medicines", "distributions")
    if report_type not in valid_types:
        abort(404)
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()

    with db_cursor(commit=True) as (_, cursor):
        headers, _, csv_rows = _fetch_report_data(cursor, report_type, date_from, date_to)
        log_audit(cursor, "EXPORT_REPORT", "report", report_type, f"Exported {len(csv_rows)} rows to CSV.")

    filename = f"healthcamp_{report_type}_{date.today().isoformat()}.csv"
    return build_csv_response(filename, headers, csv_rows)


# ---------------------------------------------------------------------------
# Admin: Users, Roles, Contact Inbox & Audit Logs
# ---------------------------------------------------------------------------
@app.route("/users")
@roles_required("admin")
def users():
    with db_cursor() as (_, cursor):
        cursor.execute(
            """
            SELECT id, full_name, email, role, is_active, email_verified, id_type, id_last4,
                   id_doc_filename, identity_status, identity_notes, verified_at, failed_attempts,
                   locked_until, last_login, created_at
            FROM users
            ORDER BY (identity_status = 'pending') DESC, created_at DESC
            """
        )
        all_users = cursor.fetchall()
        cursor.execute(
            "SELECT * FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT 40"
        )
        audit_logs = cursor.fetchall()
        cursor.execute(
            "SELECT * FROM contact_messages ORDER BY created_at DESC LIMIT 20"
        )
        messages = cursor.fetchall()
    return render_template("users.html", users=all_users, audit_logs=audit_logs, messages=messages, roles=USER_ROLES)


@app.route("/users/<int:user_id>/verify-identity", methods=["POST"])
@roles_required("admin")
def admin_verify_identity(user_id):
    decision = request.form.get("decision", "").strip().lower()
    notes = request.form.get("notes", "").strip()
    if decision not in ("verified", "rejected"):
        flash("Invalid verification decision.", "danger")
        return redirect(url_for("users"))

    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT email FROM users WHERE id = %s", (user_id,))
        u = cursor.fetchone()
        if not u:
            abort(404)
        cursor.execute(
            """
            UPDATE users
            SET identity_status=%s, identity_notes=%s, verified_by=%s, verified_at=NOW()
            WHERE id=%s
            """,
            (decision, notes[:255] if notes else None, session.get("user_id"), user_id),
        )
        log_audit(
            cursor,
            "VERIFY_IDENTITY" if decision == "verified" else "REJECT_IDENTITY",
            "user",
            user_id,
            f"Marked {u['email']} identity as {decision}. {notes}".strip(),
        )
    flash(f"Identity for '{u['email']}' marked as {decision}.", "success" if decision == "verified" else "warning")
    return redirect(url_for("users"))


@app.route("/users/add", methods=["POST"])
@roles_required("admin")
def user_add():
    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip().lower()
    role = request.form.get("role", "staff").strip()
    password = request.form.get("password", "")

    if not full_name or not EMAIL_RE.match(email) or role not in USER_ROLES:
        flash("Provide a valid name, email address, and role.", "danger")
        return redirect(url_for("users"))
    pw_issues = validate_password_strength(password)
    if pw_issues:
        flash("Password must include " + ", ".join(pw_issues) + ".", "danger")
        return redirect(url_for("users"))

    try:
        with db_cursor(commit=True) as (_, cursor):
            cursor.execute(
                "INSERT INTO users (full_name, email, password_hash, role, is_active) VALUES (%s, %s, %s, %s, 1)",
                (full_name[:120], email[:120], generate_password_hash(password, method="pbkdf2:sha256"), role),
            )
            uid = cursor.lastrowid
            log_audit(cursor, "CREATE_USER", "user", uid, f"Created {role} account for {email}.")
        flash(f"Created {role} account for {full_name}.", "success")
    except mysql.connector.IntegrityError:
        flash(f"An account with email '{email}' already exists.", "danger")

    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/toggle", methods=["POST"])
@roles_required("admin")
def user_toggle(user_id):
    if user_id == session.get("user_id"):
        flash("You cannot deactivate your own active admin account.", "warning")
        return redirect(url_for("users"))
    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT email, is_active FROM users WHERE id = %s", (user_id,))
        user = cursor.fetchone()
        if not user:
            abort(404)
        new_state = 0 if user["is_active"] else 1
        cursor.execute("UPDATE users SET is_active = %s WHERE id = %s", (new_state, user_id))
        log_audit(
            cursor,
            "ACTIVATE_USER" if new_state else "DEACTIVATE_USER",
            "user",
            user_id,
            f"Set active={new_state} for {user['email']}.",
        )
    flash(f"Account '{user['email']}' {'activated' if new_state else 'deactivated'}.", "info")
    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/reset-password", methods=["POST"])
@roles_required("admin")
def user_reset_password(user_id):
    password = request.form.get("password", "")
    pw_issues = validate_password_strength(password)
    if pw_issues:
        flash("New password must include " + ", ".join(pw_issues) + ".", "danger")
        return redirect(url_for("users"))

    with db_cursor(commit=True) as (_, cursor):
        cursor.execute("SELECT email FROM users WHERE id = %s", (user_id,))
        user = cursor.fetchone()
        if not user:
            abort(404)
        cursor.execute(
            "UPDATE users SET password_hash = %s WHERE id = %s",
            (generate_password_hash(password, method="pbkdf2:sha256"), user_id),
        )
        log_audit(cursor, "RESET_PASSWORD", "user", user_id, f"Password reset for {user['email']}.")
    flash(f"Password updated for '{user['email']}'.", "success")
    return redirect(url_for("users"))


if __name__ == "__main__":
    app.run(debug=app.config["DEBUG"], host="127.0.0.1", port=5000)
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)