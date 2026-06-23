# Rate Limiting

This build includes server-side rate limiting for the main POST actions.

## Protected actions

| Action | Default limit |
|---|---:|
| Registration start by IP | 5 / hour |
| Registration start by email/login | 3 / hour |
| OTP verification by IP | 20 / hour |
| OTP verification by registration token | 8 / 15 minutes |
| Login by IP | 20 / 15 minutes |
| Login by email/login | 10 / 15 minutes |
| Password reset request by IP | 5 / hour |
| Password reset request by email/login | 3 / hour |
| Password reset verification by IP | 20 / hour |
| Password reset verification by reset token | 8 / 15 minutes |
| Password change by IP | 10 / hour |
| Password change by user | 5 / hour |
| Upload by IP | 30 / hour |
| Upload by user | 20 / hour |
| Comment by IP | 60 / 10 minutes |
| Comment by user | 30 / 10 minutes |
| Like by IP | 120 / 5 minutes |
| Like by user | 60 / 5 minutes |
| Community creation by IP | 10 / hour |
| Community creation by user | 5 / hour |

## Database table

The app creates this table automatically on startup:

```text
rate_limit_events
```

The table stores only:

- action name
- hashed rate-limit key
- event timestamp

It does not store raw IP addresses, emails, usernames, session IDs, OTP tokens, or password-reset tokens.

## Privacy secret

The hash key uses `PRIVACY_HASH_SECRET`, falling back to `APP_SECRET`, and finally to a local-development fallback value.

For production, set a long private value generated with `secrets.token_urlsafe(48)`. Production rejects placeholders and secrets shorter than `PRIVATE_SECRET_MIN_CHARS`:

```env
PRIVATE_SECRET_MIN_CHARS=32
PRIVACY_HASH_SECRET=replace-with-generated-48-byte-random-secret
# APP_SECRET=replace-with-different-generated-48-byte-random-secret
```

## User-facing behavior

When a limit is exceeded, the app redirects back with this type of message:

```text
Too many attempts. Please try again after about X minutes.
```

The response also includes a `Retry-After` header.

## Registration pause switch

For closed beta, maintenance, or abuse response, the app can pause new registrations while still allowing existing users to log in:

```env
REGISTRATION_ENABLED=0
```

Set it back to `1` when public registration should reopen. This is not a substitute for CAPTCHA/bot protection at larger scale, but it gives the operator a fast operational control.

## Production note

This database-backed limiter is suitable for this single-server starter build. For a larger multi-server deployment, use a shared store such as Redis or a managed rate-limiting layer.
