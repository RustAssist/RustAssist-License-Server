"""
RustAssist License Server
Manages license key creation, activation, and validation for RustAssist bot guilds.

Schema:
  licenses            — one row per key; single-use (consumed on activation)
  guild_subscriptions — one row per guild; expiry extends with each key applied
  activations         — audit log of every key redemption

Database backend is configured via DATABASE_URL (SQLAlchemy connection string).
Examples:
  SQLite  (default): sqlite:///licenses.db
  PostgreSQL:        postgresql://user:pass@localhost/licenses
  MySQL:             mysql+pymysql://user:pass@localhost/licenses
"""

import os
import re
import uuid
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from dotenv import load_dotenv

load_dotenv()

ADMIN_KEY = os.getenv("ADMIN_KEY", "")
BOT_API_KEY = os.getenv("BOT_API_KEY", "")

if not ADMIN_KEY:
    raise RuntimeError("ADMIN_KEY environment variable is not set.")
if not BOT_API_KEY:
    raise RuntimeError("BOT_API_KEY environment variable is not set.")

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", "sqlite:///licenses.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class License(db.Model):
    """A license key. Single-use: consumed (used=True) when activated."""
    __tablename__ = "licenses"

    id               = db.Column(db.Integer, primary_key=True)
    key              = db.Column(db.String(64), nullable=False, unique=True)
    duration_seconds = db.Column(db.Integer, nullable=True, default=None)   # None = lifetime
    duration_label   = db.Column(db.String(32), nullable=True, default=None)
    note             = db.Column(db.String(255), nullable=False, default="")
    created_at       = db.Column(db.String(40), nullable=False)
    revoked          = db.Column(db.Boolean, nullable=False, default=False)
    used             = db.Column(db.Boolean, nullable=False, default=False)  # True once redeemed

    def to_dict(self):
        return {
            "id":               self.id,
            "key":              self.key,
            "duration_seconds": self.duration_seconds,
            "duration_label":   self.duration_label,
            "note":             self.note,
            "created_at":       self.created_at,
            "revoked":          self.revoked,
            "used":             self.used,
        }


class GuildSubscription(db.Model):
    """Active subscription state for a Discord guild.
    expires_at is None for a lifetime subscription."""
    __tablename__ = "guild_subscriptions"

    id         = db.Column(db.Integer, primary_key=True)
    guild_id   = db.Column(db.String(32), nullable=False, unique=True)
    expires_at = db.Column(db.String(40), nullable=True, default=None)
    updated_at = db.Column(db.String(40), nullable=False)
    revoked    = db.Column(db.Boolean, nullable=False, default=False)

    def to_dict(self):
        return {
            "id":         self.id,
            "guild_id":   self.guild_id,
            "expires_at": self.expires_at,
            "updated_at": self.updated_at,
            "revoked":    self.revoked,
        }


class Activation(db.Model):
    """Audit log — records every key redemption."""
    __tablename__ = "activations"

    id               = db.Column(db.Integer, primary_key=True)
    license_key      = db.Column(db.String(64), nullable=False)
    guild_id         = db.Column(db.String(32), nullable=False)
    activated_at     = db.Column(db.String(40), nullable=False)
    duration_seconds = db.Column(db.Integer, nullable=True)
    duration_label   = db.Column(db.String(32), nullable=True)

    def to_dict(self):
        return {
            "id":               self.id,
            "license_key":      self.license_key,
            "guild_id":         self.guild_id,
            "activated_at":     self.activated_at,
            "duration_seconds": self.duration_seconds,
            "duration_label":   self.duration_label,
        }


def init_db():
    with app.app_context():
        db.create_all()


# ---------------------------------------------------------------------------
# Duration parser
# ---------------------------------------------------------------------------

# Supported units:
#   s / sec / secs / second / seconds
#   m / min / mins / minute / minutes
#   h / hr  / hrs  / hour   / hours
#   d / day / days
#   w / wk  / wks  / week   / weeks
#
# Accepts combined strings like "1w2d3h30m45s" or single values like "30d".

_UNIT_MAP = {
    's': 1, 'sec': 1, 'secs': 1, 'second': 1, 'seconds': 1,
    'm': 60, 'min': 60, 'mins': 60, 'minute': 60, 'minutes': 60,
    'h': 3600, 'hr': 3600, 'hrs': 3600, 'hour': 3600, 'hours': 3600,
    'd': 86400, 'day': 86400, 'days': 86400,
    'w': 604800, 'wk': 604800, 'wks': 604800, 'week': 604800, 'weeks': 604800,
}
_DURATION_RE = re.compile(r'(\d+)\s*([a-z]+)', re.IGNORECASE)


def parse_duration(value: str):
    """
    Parse a duration string into total seconds (int).
    Returns None if the string is empty/None (lifetime).
    Raises ValueError on invalid input.

    Examples: "30d", "1w", "12h", "90m", "45s", "1w2d3h30m"
    """
    if not value:
        return None
    value = value.strip()
    matches = _DURATION_RE.findall(value)
    if not matches:
        raise ValueError(f"Cannot parse duration: '{value}'")
    total = 0
    for amount_str, unit in matches:
        unit_lower = unit.lower()
        if unit_lower not in _UNIT_MAP:
            raise ValueError(f"Unknown duration unit: '{unit}'")
        total += int(amount_str) * _UNIT_MAP[unit_lower]
    if total <= 0:
        raise ValueError("Duration must be greater than zero")
    return total


# ---------------------------------------------------------------------------
# Auth decorators
# ---------------------------------------------------------------------------

def require_admin_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        key = request.headers.get("X-Admin-Key") or ""
        if not key and request.is_json:
            key = (request.get_json(silent=True) or {}).get("admin_key", "")
        if not secrets.compare_digest(key, ADMIN_KEY):
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated


def require_bot_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        key = request.headers.get("X-Bot-Key") or ""
        if not key and request.is_json:
            key = (request.get_json(silent=True) or {}).get("bot_key", "")
        if not secrets.compare_digest(key, BOT_API_KEY):
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# Admin endpoints
# ---------------------------------------------------------------------------

@app.route("/admin/licenses/create", methods=["POST"])
@require_admin_key
def create_license():
    """
    Create a new (unused) license key.
    Body (JSON):
      - note (str, optional): Admin note for this key.
      - duration (str, optional): e.g. "30d", "1w", "12h", "90m", "1w2d3h".
                                  Omit (or null) for a lifetime key.
    The key is single-use. When activated, its duration is added to the guild's
    current subscription expiry (or starts a fresh subscription if none exists).
    """
    data = request.get_json(silent=True) or {}
    note = str(data.get("note", ""))[:255]
    duration_str = data.get("duration") or None

    duration_seconds = None
    duration_label = None
    if duration_str is not None:
        try:
            duration_seconds = parse_duration(str(duration_str))
            duration_label = str(duration_str).strip()
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

    license_key = str(uuid.uuid4()).replace("-", "").upper()
    now = datetime.now(timezone.utc).isoformat()

    lic = License(
        key=license_key,
        created_at=now,
        duration_seconds=duration_seconds,
        duration_label=duration_label,
        note=note
    )
    db.session.add(lic)
    db.session.commit()

    return jsonify({
        "key":              license_key,
        "created_at":       now,
        "duration":         duration_label,
        "duration_seconds": duration_seconds,
        "note":             note,
    }), 201


@app.route("/admin/licenses/revoke", methods=["POST"])
@require_admin_key
def revoke_license():
    """
    Revoke an unused license key so it can no longer be activated.
    Body (JSON):
      - license_key (str): The key to revoke.
    """
    data = request.get_json(silent=True) or {}
    license_key = data.get("license_key", "").strip().upper()
    if not license_key:
        return jsonify({"error": "license_key is required"}), 400

    lic = License.query.filter_by(key=license_key).first()
    if not lic:
        return jsonify({"error": "License not found"}), 404

    lic.revoked = True
    db.session.commit()

    return jsonify({"success": True, "message": f"License {license_key} has been revoked."})


@app.route("/admin/licenses", methods=["GET"])
@require_admin_key
def list_licenses():
    """List all license keys."""
    rows = License.query.order_by(License.id.desc()).all()
    return jsonify([r.to_dict() for r in rows])


@app.route("/admin/licenses/<string:license_key>", methods=["DELETE"])
@require_admin_key
def delete_license(license_key):
    """Permanently delete a license key and its activation records."""
    license_key = license_key.strip().upper()
    lic = License.query.filter_by(key=license_key).first()
    if not lic:
        return jsonify({"error": "License not found"}), 404
    Activation.query.filter_by(license_key=license_key).delete()
    db.session.delete(lic)
    db.session.commit()
    return jsonify({"success": True})


# ---------------------------------------------------------------------------
# Admin — Guild subscription endpoints
# ---------------------------------------------------------------------------

@app.route("/admin/guilds", methods=["GET"])
@require_admin_key
def list_guilds():
    """List all guild subscriptions."""
    rows = GuildSubscription.query.order_by(GuildSubscription.id.desc()).all()
    return jsonify([r.to_dict() for r in rows])


@app.route("/admin/guilds/revoke", methods=["POST"])
@require_admin_key
def revoke_guild():
    """
    Immediately revoke a guild's subscription (bot stops working for that guild).
    Body (JSON):
      - guild_id (str)
    """
    data = request.get_json(silent=True) or {}
    guild_id = data.get("guild_id", "").strip()
    if not guild_id:
        return jsonify({"error": "guild_id is required"}), 400

    sub = GuildSubscription.query.filter_by(guild_id=guild_id).first()
    if not sub:
        return jsonify({"error": "No subscription found for this guild"}), 404

    sub.revoked = True
    sub.updated_at = datetime.now(timezone.utc).isoformat()
    db.session.commit()
    return jsonify({"success": True})


@app.route("/admin/guilds/restore", methods=["POST"])
@require_admin_key
def restore_guild():
    """
    Restore (un-revoke) a guild's subscription.
    Body (JSON):
      - guild_id (str)
    """
    data = request.get_json(silent=True) or {}
    guild_id = data.get("guild_id", "").strip()
    if not guild_id:
        return jsonify({"error": "guild_id is required"}), 400

    sub = GuildSubscription.query.filter_by(guild_id=guild_id).first()
    if not sub:
        return jsonify({"error": "No subscription found for this guild"}), 404

    sub.revoked = False
    sub.updated_at = datetime.now(timezone.utc).isoformat()
    db.session.commit()
    return jsonify({"success": True})


@app.route("/admin/guilds/reset", methods=["POST"])
@require_admin_key
def reset_guild():
    """
    Delete a guild's subscription record entirely (guild must re-activate a key).
    Body (JSON):
      - guild_id (str)
    """
    data = request.get_json(silent=True) or {}
    guild_id = data.get("guild_id", "").strip()
    if not guild_id:
        return jsonify({"error": "guild_id is required"}), 400

    sub = GuildSubscription.query.filter_by(guild_id=guild_id).first()
    if not sub:
        return jsonify({"error": "No subscription found for this guild"}), 404

    db.session.delete(sub)
    db.session.commit()
    return jsonify({"success": True})


# ---------------------------------------------------------------------------
# Admin — Activation history
# ---------------------------------------------------------------------------

@app.route("/admin/activations", methods=["GET"])
@require_admin_key
def list_activations():
    """
    List all activation records. Optionally filter by guild.
    Query params:
      - guild_id (optional): filter to a specific guild
    """
    guild_id = request.args.get("guild_id")
    q = Activation.query
    if guild_id:
        q = q.filter_by(guild_id=guild_id.strip())
    rows = q.order_by(Activation.id.desc()).all()
    return jsonify([r.to_dict() for r in rows])


# ---------------------------------------------------------------------------
# Bot-facing endpoints
# ---------------------------------------------------------------------------

@app.route("/licenses/activate", methods=["POST"])
@require_bot_key
def activate_license():
    """
    Activate (consume) a license key for a Discord guild.

    Rules:
      - Each key is single-use; once consumed it cannot be used again.
      - If the guild already has an active subscription the key's duration is
        ADDED to the current expiry (time stacking).
      - If the guild's subscription has already expired the duration starts
        from now instead.
      - A lifetime key (no duration) overrides the guild to lifetime regardless
        of any existing subscription.

    Body (JSON):
      - license_key (str): The license key the user provided.
      - guild_id (str): The Discord guild ID.
    """
    data = request.get_json(silent=True) or {}
    license_key = data.get("license_key", "").strip().upper()
    guild_id = data.get("guild_id", "").strip()

    if not license_key or not guild_id:
        return jsonify({"error": "license_key and guild_id are required"}), 400

    if not guild_id.isdigit():
        return jsonify({"error": "Invalid guild_id"}), 400

    lic = License.query.filter_by(key=license_key).first()

    if not lic:
        return jsonify({"success": False, "error": "Invalid license key"}), 404

    if lic.revoked:
        return jsonify({"success": False, "error": "License key has been revoked"}), 403

    if lic.used:
        return jsonify({"success": False, "error": "License key has already been used"}), 409

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()

    # Check guild subscription
    sub = GuildSubscription.query.filter_by(guild_id=guild_id).first()

    if sub and sub.revoked:
        return jsonify({"success": False, "error": "This server's subscription has been revoked by an administrator"}), 403

    # Calculate new expiry
    if lic.duration_seconds is None:
        # Lifetime key — override to lifetime
        new_expires_at = None
    else:
        if sub and sub.expires_at:
            current_expires = datetime.fromisoformat(sub.expires_at)
            # Extend from the later of (current expiry, now) so expired time is not counted
            base = current_expires if current_expires > now_dt else now_dt
        else:
            base = now_dt
        new_expires_at = (base + timedelta(seconds=lic.duration_seconds)).isoformat()

    # Update or create guild subscription
    if sub:
        sub.expires_at = new_expires_at
        sub.updated_at = now_iso
    else:
        sub = GuildSubscription(
            guild_id=guild_id,
            expires_at=new_expires_at,
            updated_at=now_iso,
        )
        db.session.add(sub)

    # Mark key as consumed and record activation
    lic.used = True
    db.session.add(Activation(
        license_key=license_key,
        guild_id=guild_id,
        activated_at=now_iso,
        duration_seconds=lic.duration_seconds,
        duration_label=lic.duration_label,
    ))
    db.session.commit()

    return jsonify({
        "success":    True,
        "guild_id":   guild_id,
        "expires_at": new_expires_at,
    })


@app.route("/licenses/validate", methods=["POST"])
@require_bot_key
def validate_license():
    """
    Check whether a guild has a valid active subscription.
    Body (JSON):
      - guild_id (str): The Discord guild ID to check.
    """
    data = request.get_json(silent=True) or {}
    guild_id = data.get("guild_id", "").strip()

    if not guild_id:
        return jsonify({"error": "guild_id is required"}), 400

    if not guild_id.isdigit():
        return jsonify({"valid": False, "reason": "Invalid guild_id"})

    sub = GuildSubscription.query.filter_by(guild_id=guild_id).first()

    if not sub:
        return jsonify({"valid": False, "reason": "No active license found for this server"})

    if sub.revoked:
        return jsonify({"valid": False, "reason": "Server subscription has been revoked"})

    if sub.expires_at:
        expires_at_dt = datetime.fromisoformat(sub.expires_at)
        if datetime.now(timezone.utc) > expires_at_dt:
            return jsonify({"valid": False, "reason": "License has expired"})

    return jsonify({
        "valid":      True,
        "expires_at": sub.expires_at,
        "updated_at": sub.updated_at,
    })


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", 5000))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    app.run(host=host, port=port, debug=debug)
