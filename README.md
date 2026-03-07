# RustAssist License Server

A lightweight Python/Flask REST API that creates, activates, and validates per-guild license keys for the RustAssist Discord bot.

## Setup

```bash
cd RustAssist-License-Server
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # Linux/macOS

pip install -r requirements.txt
cp .env.example .env
# Edit .env and set ADMIN_KEY and BOT_API_KEY to strong random secrets
python app.py
```

The server listens on `http://0.0.0.0:5000` by default.

---

## API Reference

### Authentication

| Header | Used by |
|--------|---------|
| `X-Admin-Key` | Admin endpoints |
| `X-Bot-Key` | Bot-facing endpoints |

---

### Admin Endpoints

#### `POST /admin/licenses/create`
Creates a new license key.

**Request body:**
```json
{
  "note": "Customer name or order ID",
  "expires_days": 30
}
```
Omit `expires_days` (or set to `null`) for a lifetime license.

**Response:**
```json
{
  "key": "ABCDEF1234567890...",
  "created_at": "2026-03-07T12:00:00+00:00",
  "expires_at": "2026-04-06T12:00:00+00:00",
  "note": "Customer name"
}
```

---

#### `POST /admin/licenses/revoke`
Revokes a license (guild loses access immediately on next validation).

**Request body:**
```json
{ "license_key": "ABCDEF..." }
```

---

#### `POST /admin/licenses/unlink`
Unlinks a license from its guild without revoking it (lets the key be reused on another guild).

**Request body:**
```json
{ "license_key": "ABCDEF..." }
```

---

#### `GET /admin/licenses`
Returns all licenses.

---

#### `DELETE /admin/licenses/<key>`
Permanently deletes a license record.

---

### Bot-Facing Endpoints

#### `POST /licenses/activate`
Binds a license key to a Discord guild. Called by the bot when a guild admin runs `/activate <key>`.

**Request body:**
```json
{
  "license_key": "ABCDEF...",
  "guild_id": "1234567890123456789"
}
```

---

#### `POST /licenses/validate`
Checks whether a guild has a valid active license. Called by the bot on startup, when a new guild joins, and periodically.

**Request body:**
```json
{ "guild_id": "1234567890123456789" }
```

**Response (valid):**
```json
{ "valid": true, "expires_at": null, "activated_at": "2026-03-07T..." }
```

**Response (invalid):**
```json
{ "valid": false, "reason": "No active license found for this server" }
```

---

#### `GET /health`
Returns `{"status": "ok"}`. Use for uptime monitoring.

---

## Production Deployment

Run behind a reverse proxy (nginx/caddy) with HTTPS. Example with gunicorn:

```bash
pip install gunicorn
gunicorn -w 2 -b 127.0.0.1:5000 app:app
```

Set `FLASK_DEBUG=false` in `.env` for production.
