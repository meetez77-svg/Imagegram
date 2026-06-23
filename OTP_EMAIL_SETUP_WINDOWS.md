# OTP Email Setup - Windows Local Testing

## 1. Create `.env`

Copy `.env.example` and rename the copy to `.env`.

## 2. For Gmail sender account

Use these values:

```env
OTP_DELIVERY_MODE=smtp
OTP_REQUIRE_DELIVERY=1
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=your-sender-gmail@gmail.com
SMTP_PASSWORD=your-gmail-app-password
SMTP_FROM=your-sender-gmail@gmail.com
SMTP_USE_TLS=1
SMTP_USE_SSL=0
```

Important: `SMTP_PASSWORD` must be a Gmail App Password, not your normal Gmail login password.

## 3. Run the app

Double-click `run.bat` or run:

```bat
python app.py
```

When the server starts, it should show:

```text
OTP delivery: SMTP email configured.
```

If it shows:

```text
OTP delivery: local development log mode.
```

then `.env` is missing, saved in the wrong folder, or SMTP variables are incomplete.

## 4. Test

Create an account using a real email address. The browser should show:

```text
OTP sent to your email address. Enter it below to activate your account.
```

Check Inbox and Spam/Promotions. If email fails, the terminal will print `[OTP EMAIL ERROR]` with the reason.
