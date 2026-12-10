import os
import uuid
import hashlib
import secrets
import mimetypes
from pathlib import Path
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, abort, send_file, jsonify
)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user, login_required,
    logout_user, current_user
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sqlalchemy import func
import pyotp

SECRET = os.environ.get("SECRET_KEY", "")
if len(SECRET) < 32:
    raise RuntimeError("SECRET_KEY must be a random string of at least 32 characters.")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET,
    SQLALCHEMY_DATABASE_URI=os.environ.get("DATABASE_URL", "sqlite:///vault.db").replace("postgres://", "postgresql://", 1),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    MAX_CONTENT_LENGTH=int(os.environ.get("MAX_UPLOAD_BYTES", str(5 * 1024**3))),
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "true").lower() == "true",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

db = SQLAlchemy(app)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Sign in to access VAULTxYB."

# Free Local Disk Storage Configuration
CAPACITY = int(os.environ.get("STORAGE_CAPACITY_BYTES", str(50 * 1024**3)))
STORAGE_DIR = Path(os.environ.get("STORAGE_DIR", "vault_storage")).resolve()
STORAGE_DIR.mkdir(parents=True, exist_ok=True)
STORAGE_READY = os.access(STORAGE_DIR, os.W_OK)


def get_storage_path(object_key: str) -> Path:
    """Safely resolve a file path inside STORAGE_DIR and prevent path traversal."""
    target = (STORAGE_DIR / object_key).resolve()
    if STORAGE_DIR not in target.parents:
        raise ValueError("Invalid storage path.")
    return target


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=True, nullable=False)
    totp_secret = db.Column(db.String(64))
    totp_enabled = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def set_password(self, password):
        self.password_hash = generate_password_hash(password, method="scrypt")

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class StoredFile(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    original_name = db.Column(db.String(255), nullable=False)
    object_key = db.Column(db.String(512), unique=True, nullable=False)
    mime_type = db.Column(db.String(160), nullable=False)
    size = db.Column(db.BigInteger, nullable=False)
    sha256 = db.Column(db.String(64), nullable=False)
    folder = db.Column(db.String(500), default="", nullable=False)
    uploaded_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)


class ShareLink(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    file_id = db.Column(db.String(36), db.ForeignKey("stored_file.id", ondelete="CASCADE"), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)


class AuditEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(80), nullable=False)
    detail = db.Column(db.String(500), default="")
    ip_hash = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def audit(action, detail=""):
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()
    ip_hash = hashlib.sha256((ip + SECRET).encode()).hexdigest()
    db.session.add(AuditEvent(action=action, detail=detail[:500], ip_hash=ip_hash))
    db.session.commit()


def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


def used_bytes():
    return db.session.query(func.coalesce(func.sum(StoredFile.size), 0)).scalar() or 0


def valid_name(name):
    name = secure_filename(name or "")
    if not name or name in {".", ".."} or len(name) > 240:
        return None
    return name


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.errorhandler(413)
def too_large(_):
    flash("Upload exceeds the configured per-request limit.", "error")
    return redirect(url_for("dashboard"))


@app.route("/health")
def health():
    return jsonify(status="ok", storage_configured=STORAGE_READY, backend="local_disk")


@app.route("/setup", methods=["GET", "POST"])
def setup():
    if User.query.first():
        abort(404)
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        if len(username) < 3 or len(username) > 60 or len(password) < 14:
            flash("Use a username of 3–60 characters and a password of at least 14 characters.", "error")
            return render_template("setup.html")
        user = User(username=username)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        audit("initial_admin_created", username)
        login_user(user)
        return redirect(url_for("dashboard"))
    return render_template("setup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            if user.totp_enabled:
                code = (request.form.get("totp") or "").strip()
                if not pyotp.TOTP(user.totp_secret).verify(code, valid_window=1):
                    audit("login_mfa_failed", username)
                    flash("Invalid authenticator code.", "error")
                    return render_template("login.html")
            login_user(user, remember=False, fresh=True)
            audit("login_success", username)
            return redirect(url_for("dashboard"))
        audit("login_failed", username)
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    audit("logout", current_user.username)
    logout_user()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    files = StoredFile.query.order_by(StoredFile.uploaded_at.desc()).limit(200).all()
    total = used_bytes()
    folders = sorted({f.folder for f in StoredFile.query.with_entities(StoredFile.folder).all() if f.folder})
    return render_template(
        "dashboard.html",
        files=files,
        total=total,
        capacity=CAPACITY,
        folders=folders,
        storage_ready=STORAGE_READY
    )


@app.post("/upload")
@login_required
def upload():
    if not STORAGE_READY:
        flash("Local storage directory is not writable.", "error")
        return redirect(url_for("dashboard"))

    incoming = request.files.getlist("files")
    folder = (request.form.get("folder") or "").strip().strip("/")
    if len(folder) > 450 or ".." in folder.split("/"):
        abort(400)

    if not incoming or not any(f.filename for f in incoming):
        flash("Choose at least one file.", "error")
        return redirect(url_for("dashboard"))

    current_total = used_bytes()
    accepted = 0

    for file in incoming:
        if not file.filename:
            continue
        safe = valid_name(file.filename)
        if not safe:
            flash("A filename was rejected. Rename it and try again.", "error")
            continue

        key = f"{uuid.uuid4().hex}.bin"
        target_path = get_storage_path(key)
        mime = mimetypes.guess_type(safe)[0] or "application/octet-stream"

        try:
            hasher = hashlib.sha256()
            file_size = 0
            quota_exceeded = False

            with open(target_path, "wb") as out_f:
                while True:
                    chunk = file.stream.read(1024 * 1024)
                    if not chunk:
                        break
                    file_size += len(chunk)
                    if current_total + file_size > CAPACITY:
                        quota_exceeded = True
                        break
                    hasher.update(chunk)
                    out_f.write(chunk)

            if quota_exceeded:
                target_path.unlink(missing_ok=True)
                flash("Storage quota reached. Remaining files were not uploaded.", "error")
                break

            if file_size == 0:
                target_path.unlink(missing_ok=True)
                continue

            digest = hasher.hexdigest()
            row = StoredFile(
                original_name=safe,
                object_key=key,
                mime_type=mime,
                size=file_size,
                sha256=digest,
                folder=folder
            )
            db.session.add(row)
            db.session.commit()
            current_total += file_size
            accepted += 1

        except Exception:
            db.session.rollback()
            target_path.unlink(missing_ok=True)
            app.logger.exception("Upload failed")
            flash("An upload failed. Check server logs and disk permissions.", "error")
            break

    if accepted:
        audit("files_uploaded", f"{accepted} file(s), folder={folder}")
        flash(f"Uploaded {accepted} file(s).", "success")
    return redirect(url_for("dashboard"))


@app.get("/download/<file_id>")
@login_required
def download(file_id):
    row = db.session.get(StoredFile, file_id)
    if not row:
        abort(404)
    try:
        file_path = get_storage_path(row.object_key)
        if not file_path.is_file():
            abort(404)
        audit("file_downloaded", row.original_name)
        return send_file(
            file_path,
            as_attachment=True,
            download_name=row.original_name,
            mimetype="application/octet-stream"
        )
    except Exception:
        app.logger.exception("Download failed")
        abort(503)


@app.post("/share/<file_id>")
@login_required
def create_share(file_id):
    row = db.session.get(StoredFile, file_id)
    if not row:
        abort(404)
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    expiry = datetime.now(timezone.utc) + timedelta(hours=24)
    db.session.add(ShareLink(token_hash=token_hash, file_id=row.id, expires_at=expiry))
    db.session.commit()
    audit("share_link_created", row.original_name)
    scheme = "https" if request.is_secure else "http"
    link = url_for("shared_download", token=raw_token, _external=True, _scheme=scheme)
    flash(f"24-hour transfer link: {link}", "success")
    return redirect(url_for("dashboard"))


@app.get("/s/<token>")
def shared_download(token):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    share = ShareLink.query.filter_by(token_hash=token_hash).first()
    if not share:
        abort(404)
    expires = share.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires < datetime.now(timezone.utc):
        abort(404)
    row = db.session.get(StoredFile, share.file_id)
    if not row:
        abort(404)
    try:
        file_path = get_storage_path(row.object_key)
        if not file_path.is_file():
            abort(404)
        audit("shared_file_downloaded", row.original_name)
        return send_file(
            file_path,
            as_attachment=True,
            download_name=row.original_name,
            mimetype="application/octet-stream"
        )
    except Exception:
        app.logger.exception("Shared download failed")
        abort(503)


@app.post("/delete/<file_id>")
@login_required
def delete_file(file_id):
    row = db.session.get(StoredFile, file_id)
    if not row:
        abort(404)
    try:
        file_path = get_storage_path(row.object_key)
        file_path.unlink(missing_ok=True)
        name = row.original_name
        db.session.delete(row)
        db.session.commit()
        audit("file_deleted", name)
        flash(f"Deleted {name}.", "success")
    except Exception:
        db.session.rollback()
        app.logger.exception("Delete failed")
        flash("Delete failed. File record was retained.", "error")
    return redirect(url_for("dashboard"))


@app.route("/security", methods=["GET", "POST"])
@admin_required
def security():
    if request.method == "POST":
        action = request.form.get("action")
        if action == "enable_mfa":
            if not current_user.totp_secret:
                current_user.totp_secret = pyotp.random_base32()
                db.session.commit()
            flash("Scan the QR provisioning URI with an authenticator app, then enter a code to confirm.", "success")
        elif action == "confirm_mfa":
            code = (request.form.get("totp") or "").strip()
            if current_user.totp_secret and pyotp.TOTP(current_user.totp_secret).verify(code, valid_window=1):
                current_user.totp_enabled = True
                db.session.commit()
                audit("mfa_enabled", current_user.username)
                flash("Two-factor authentication enabled.", "success")
            else:
                flash("Code did not verify.", "error")
        elif action == "disable_mfa":
            current_user.totp_enabled = False
            current_user.totp_secret = None
            db.session.commit()
            audit("mfa_disabled", current_user.username)
            flash("Two-factor authentication disabled.", "success")
        return redirect(url_for("security"))

    provisioning_uri = (
        pyotp.TOTP(current_user.totp_secret).provisioning_uri(name=current_user.username, issuer_name="VAULTxYB")
        if current_user.totp_secret and not current_user.totp_enabled
        else None
    )
    events = AuditEvent.query.order_by(AuditEvent.created_at.desc()).limit(40).all()
    return render_template("security.html", provisioning_uri=provisioning_uri, events=events)


@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="You do not have permission to access this page."), 403


@app.errorhandler(404)
def missing(_):
    return render_template("error.html", code=404, message="That page or file was not found."), 404


with app.app_context():
    db.create_all()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
