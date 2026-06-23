# ImageGram V3 - Cinematic Notebook UI

A small Python/SQLite image feed with a polished dark cinematic notebook interface.

## Design refresh in this package

- Modern glassmorphism top navigation and responsive layout.
- Improved hero section with feed statistics and clear call-to-action buttons.
- Redesigned cards, forms, comments, account details, and mobile spacing.
- Lazy-loaded feed images and a small footer notice.
- Account flow, upload flow, likes, and comments are preserved.

## V3 additions

- User registration through OTP verification.
- OTP is stored only as an HMAC hash, not plain text.
- OTP is no longer displayed on the verification webpage.
- Email OTP delivery through SMTP environment variables.
- Local-development fallback prints OTP only in the server terminal when SMTP is not configured.
- Incorrect OTP attempts are limited per registration session.
- Login brute-force protection temporarily locks repeated failed attempts by email/IP.
- Unique username for every user.
- Email address + password can be used later to log in again.
- Private **User Details** page for the current logged-in user.
- Logged-in users can upload, like, and comment using their own username.
- Uploads are validated by file signature, declared MIME type, and image dimensions before storage.
- Static/upload file serving uses safe path containment checks and security response headers.
- Production rejects weak private secrets and records a schema version for health checks.
- Public beta policy pages are available at `/privacy`, `/terms`, `/content-policy`, and `/account-deletion`.
- `REGISTRATION_ENABLED=0` can temporarily pause new accounts during abuse-control or invite-only beta periods.
- `backup_imagegram.py` can create database and uploads backups from persistent storage.

## OTP delivery modes

### Local development

If SMTP is not configured, the app uses local log mode. The OTP is printed only in the server terminal, not on the webpage.

```text
OTP_DELIVERY_MODE=log
```

This is useful for testing on your own machine only.

### Public/production email OTP

For a hosted site, configure SMTP and require real delivery:

```text
OTP_DELIVERY_MODE=smtp
OTP_REQUIRE_DELIVERY=1
SMTP_HOST=smtp.your-provider.com
SMTP_PORT=587
SMTP_USERNAME=your-smtp-username
SMTP_PASSWORD=your-smtp-password
SMTP_FROM=no-reply@yourdomain.com
SMTP_USE_TLS=1
SMTP_USE_SSL=0
OTP_MAX_VERIFY_ATTEMPTS=5
```

Use your email provider's SMTP host, port, username, password/app-password, and sender email.

## Administrator access

There is no hardcoded default admin username. To access the admin panel publicly, set the intended admin username privately in `.env` or in your hosting provider's environment variables:

```text
ADMIN_USERNAMES=YourAdminUsername
```

Then create a normal account through the public registration flow using exactly that username and verify the OTP. After login, open:

```text
/admin
```

If the account already exists, set `ADMIN_USERNAMES` to that existing username and restart the app. On startup, the app promotes configured usernames to administrator status. Multiple admins may be configured with commas:

```text
ADMIN_USERNAMES=YourAdminUsername,SecondAdmin
```

For public deployment, also set:

```text
APP_ENV=production
```

When `APP_ENV=production`, the app now refuses to start unless the public-deployment safety settings are configured: admin usernames, a strong private secret, secure cookies, SMTP OTP delivery, and required OTP delivery.

Generate the private secret with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

## Registration pause mode

For controlled beta or abuse response, new account creation can be paused without blocking existing users from logging in:

```text
REGISTRATION_ENABLED=0
```

Set it back to `1` when registration should reopen.

## Login rate limiting

Repeated wrong password attempts are tracked by email address and IP address. By default, 5 wrong attempts within 15 minutes creates a 15-minute temporary lock.

```text
LOGIN_MAX_FAILED_ATTEMPTS=5
LOGIN_LOCKOUT_MINUTES=15
LOGIN_ATTEMPT_WINDOW_MINUTES=15
```

## How to run on Windows

1. Extract the ZIP.
2. Open the extracted folder.
3. Double-click `run.bat`.
4. Keep the terminal window open.
5. Browser opens at:

```text
http://127.0.0.1:8000
```

## Manual run

```bash
python app.py
```

## Backup helper

For production/persistent deployments, back up both the SQLite database and uploads directory:

```bash
DATA_DIR=/data python backup_imagegram.py --retain-days 30
```

Store backups outside the public source repository and test restore before launch.

## Notes

- The database is `imagegram.db` in the app folder unless `DATA_DIR` or `DATABASE_PATH` is configured. In production, keep it in private persistent storage such as `/data`, never in the source ZIP.
- Uploaded files are stored in the `uploads` folder unless `UPLOAD_DIR` is configured.
- Passwords are stored using PBKDF2 hashing, not plain text.
- Production registration should use SMTP email OTP with `OTP_REQUIRE_DELIVERY=1`.
- The theme is fan-made and for entertainment purpose only.

## Public upload and request hardening

This package adds stricter public-facing request handling:

- `/uploads/...` and `/static/...` are served only from their configured directories using `Path.relative_to()` containment checks.
- Common browser security headers are added to responses, including `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Content-Security-Policy`.
- `Strict-Transport-Security` is added when `COOKIE_SECURE=1`.
- Redirects correctly preserve existing query strings.
- Uploaded images are checked for allowed extension, declared MIME type, image signature, width, height, and total pixel count.

Optional upload limits:

```text
MAX_IMAGE_WIDTH=6000
MAX_IMAGE_HEIGHT=6000
MAX_IMAGE_PIXELS=24000000
```
