# ImageGram V3 Deployment Starter Guide

This package contains deployment-friendly changes to the original local app.

## Important

This is still a prototype. The OTP preview issue is fixed in this package: OTPs are not displayed on the webpage and are not stored in plain text. This version also includes CSRF tokens, basic rate limiting, safer file-serving path checks, basic browser security headers, and stricter image upload validation. Before giving it to public users at scale, still add proper database migrations, monitoring, backups, external image storage, and a production database.

## What changed

- `HOST` now defaults to `0.0.0.0` when a cloud platform provides `PORT`.
- `DATA_DIR` can be used for a persistent disk/volume.
- `DATABASE_PATH` and `UPLOAD_DIR` can be configured with environment variables.
- `COOKIE_SECURE=1` adds the Secure flag to session cookies under HTTPS.
- OTP is no longer shown on the verification page.
- OTP is no longer saved in plain text.
- SMTP email OTP support was added.
- Local-development OTP fallback prints only to the server terminal.
- Per-registration OTP verification attempts are limited.
- Added `Dockerfile`, `.dockerignore`, and `requirements.txt`.
- Added safe path containment checks for `/uploads/` and `/static/`.
- Added browser security headers for HTML, redirects, static files, and uploaded files.
- Added upload validation for MIME type, file signature, dimensions, and total pixel count.
- Added production fail-fast checks for private secret, secure cookies, SMTP OTP, OTP delivery requirement, and public app base URL.
- Added stronger password policy, password reset by email OTP/link, logged-in password change, admin audit log, and `/healthz`.
- Added production secret-strength validation, schema-version recording, schema checks in `/healthz`, registration pause mode, public policy pages, and `backup_imagegram.py`.


## Source package hygiene

The source package or Docker build context must never include private runtime data. Keep these files out of ZIPs, Git, Docker images, and public releases:

```text
.env
imagegram.db
*.db
*.sqlite
*.sqlite3
*.db-wal
*.db-shm
uploads/
data/
backups/
__pycache__/
*.pyc
```

The included `.gitignore` and `.dockerignore` are configured to exclude these files. Before publishing or building a Docker image, verify the package contents manually. Your production database and uploads should live only on private persistent storage such as `/data`.

Do not use placeholder values from `.env.example` in production. When `APP_ENV=production`, the app intentionally refuses to start if it detects placeholder secrets, placeholder admin usernames, or example base URLs. Generate secrets with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

## Local run

```bash
python app.py
```

Open:

```text
http://127.0.0.1:8000
```

In local mode without SMTP, OTP codes are printed only in the terminal running `python app.py`.

## Render / Railway / Fly-style deployment settings

Set these basic environment variables:

```text
APP_ENV=production
HOST=0.0.0.0
COOKIE_SECURE=1
DATA_DIR=<your persistent disk mount path>
ADMIN_USERNAMES=<your admin username>
PRIVATE_SECRET_MIN_CHARS=32
PRIVACY_HASH_SECRET=<long random private secret>
APP_BASE_URL=https://your-public-domain.example
REGISTRATION_ENABLED=1
OTP_DELIVERY_MODE=smtp
OTP_REQUIRE_DELIVERY=1
SMTP_HOST=smtp.your-provider.com
SMTP_PORT=587
SMTP_USERNAME=your-smtp-username
SMTP_PASSWORD=your-smtp-password
SMTP_FROM=no-reply@yourdomain.com
SMTP_USE_TLS=1
SMTP_USE_SSL=0
```

The app has no hardcoded default administrator. The username listed in `ADMIN_USERNAMES` becomes admin only after that user registers/logs in normally. If the user already exists, restart the app after setting `ADMIN_USERNAMES`; startup will promote the matching account.

The platform should provide `PORT`. Do not hardcode the port unless your platform specifically requires it.

When `APP_ENV=production`, startup fails intentionally if any required public setting is missing or unsafe. This now includes rejecting placeholder secrets and weak/short secrets. Use `APP_ENV=development` for local testing without SMTP.

## Production secret strength

Use different random values for `PRIVACY_HASH_SECRET` and any separate `APP_SECRET`. Generate each one with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Production rejects secrets shorter than `PRIVATE_SECRET_MIN_CHARS`, which defaults to `32`. Do not use repeated text, dictionary words, project names, admin names, or example values. Keep secrets only in private environment variables.

## Admin access after deployment

1. Set `ADMIN_USERNAMES` privately in your hosting environment.
2. Deploy/restart the app.
3. Register a normal account using that exact username and verify the OTP.
4. Log in and open `/admin`.

Do not place admin usernames, passwords, OTPs, or secrets in the source code package. Keep them in `.env` locally or in your hosting provider's private environment variable settings.

## Production OTP email settings

Set these environment variables in your hosting platform:

```text
OTP_DELIVERY_MODE=smtp
OTP_REQUIRE_DELIVERY=1
OTP_MAX_VERIFY_ATTEMPTS=5
SMTP_HOST=smtp.your-provider.com
SMTP_PORT=587
SMTP_USERNAME=your-smtp-username
SMTP_PASSWORD=your-smtp-password
SMTP_FROM=no-reply@yourdomain.com
SMTP_USE_TLS=1
SMTP_USE_SSL=0
```

If your SMTP provider uses implicit SSL, use the provider's SSL port and set:

```text
SMTP_USE_SSL=1
SMTP_USE_TLS=0
```

## Docker run locally

```bash
docker build -t imagegram-v3 .
docker run -p 8000:8000 -v imagegram_data:/data imagegram-v3
```

Open:

```text
http://127.0.0.1:8000
```

## Upload/security limits

Default public upload controls:

```text
MAX_UPLOAD_BYTES=10485760
MAX_IMAGE_WIDTH=6000
MAX_IMAGE_HEIGHT=6000
MAX_IMAGE_PIXELS=24000000
```

The app accepts only JPG/JPEG, PNG, GIF, and WEBP uploads. It checks the declared part MIME type, file signature, parsed image dimensions, and total pixels before writing the file. Uploaded files are decoded and re-encoded with Pillow before storage to strip metadata and normalize image payloads. Uploaded files are still user content, so for a larger public site you should move uploads to private object storage and consider malware scanning/content moderation workflows.

## Response security headers

The app adds baseline security headers to all responses. If `COOKIE_SECURE=1`, it also adds HSTS. Only enable `COOKIE_SECURE=1` when the public site is served over HTTPS, normally through your hosting provider or reverse proxy.


## Password policy and account recovery

Public deployments now enforce a stronger password policy by default:

```text
MIN_PASSWORD_CHARS=12
MAX_PASSWORD_CHARS=256
PASSWORD_RESET_EXPIRY_MINUTES=15
```

Passwords must meet the configured length and include at least one letter and one number. Users can recover accounts through `/forgot-password`; the server emails a reset link plus a six-digit reset code. In production, set `APP_BASE_URL` to the exact HTTPS public origin so reset emails contain a valid link:

```text
APP_BASE_URL=https://your-public-domain.example
```

Changing a password through `/change-password` or completing a reset deletes existing sessions for that user. A logged-in password change creates one fresh session for the current browser; a reset requires logging in again.

## Health check endpoint

The app exposes:

```text
/healthz
```

It returns JSON and checks that SQLite is reachable, the expected schema tables exist, the recorded schema version is current, and the upload directory is writable. Use this endpoint with your platform, reverse proxy, or uptime monitor. It does not expose user, database, or secret details.

## Schema version and stale database detection

Startup now records the current application schema version in the `schema_version` table after `init_db()` completes. `/healthz` fails if required tables are missing or the recorded schema version is stale. This helps catch accidental deployment against an old copied database.

For public beta, start from a private persistent `/data/imagegram.db` only. Never ship a database file inside the source package. Before replacing code in production, take a database backup, deploy the code, let startup finish, and check `/healthz`.

## Registration pause / bot-control switch

Rate limiting remains the first line of defence, but public registration can still attract bots. The package now includes a simple registration gate:

```text
REGISTRATION_ENABLED=1
```

Set it to `0` to temporarily close new account creation during an abuse incident, invite-only beta period, or maintenance window. Existing users can still log in. For larger public launch, still consider a managed bot-protection layer such as Cloudflare Turnstile or hCaptcha.

## Public policy pages

The app now exposes baseline public pages for beta deployment:

```text
/privacy
/terms
/content-policy
/account-deletion
```

Review and customise these pages before unrestricted public use, especially the operator contact channel, account deletion workflow, and jurisdiction-specific privacy terms.

## Admin audit log

Admin moderation actions are now written to `admin_audit_log`. The table records:

```text
admin_user_id
action
target_type
target_id
report_id
note
client_ip_hash
user_agent_hash
created_at
```

Client IP and user-agent values are HMAC-hashed before storage. This gives you a moderation trail without keeping raw IP addresses in the database.

## Backup and restore procedure

For public deployment, back up both persistent runtime assets:

```text
/data/imagegram.db
/data/uploads/
```

Minimum recommended backup practice:

1. Run a daily SQLite backup using the SQLite backup API or `VACUUM INTO`, not a blind file copy while the app is writing.
2. Back up `/data/uploads/` after the database backup so image files referenced by posts are preserved.
3. Copy backups off-server or outside the hosting provider's ephemeral disk.
4. Keep at least 7 daily backups and 4 weekly backups.
5. Test restore before launch and after every major schema change.

Recommended helper command included in this package:

```bash
DATA_DIR=/data python backup_imagegram.py --retain-days 30
```

The helper uses Python's SQLite backup API for the database and creates a compressed archive of `/data/uploads/`. Run it from cron, a systemd timer, or your hosting provider's scheduled-job feature.

Alternative manual SQLite backup command:

```bash
sqlite3 /data/imagegram.db "VACUUM INTO '/data/backups/imagegram-$(date +%F).db';"
```

Alternative manual uploads backup:

```bash
tar -czf /data/backups/uploads-$(date +%F).tar.gz -C /data uploads
```

Restore outline:

```bash
# stop the app first
cp /data/backups/imagegram-YYYY-MM-DD.db /data/imagegram.db
rm -rf /data/uploads
mkdir -p /data
tar -xzf /data/backups/uploads-YYYY-MM-DD.tar.gz -C /data
# start the app again
```

Never store backups inside the public source-code repository. Treat database and upload backups as private user data.
