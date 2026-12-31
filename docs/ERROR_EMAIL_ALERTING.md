# Centralized Error Email Alerting (Nodemailer + SMTP)

VERIQ includes a non-blocking operational error email alerting layer (`server/services/errorEmailAlert.ts`) integrated with the existing global Express error handler and process lifecycle listeners in `server.ts`.

## Design Guarantees

- **Opt-in & Safe by Default:** No emails are sent unless `VERIQ_ERROR_ALERT_ENABLED=true` and all required SMTP settings pass validation.
- **Non-blocking Delivery:** HTTP error alerts are queued in a bounded in-memory queue and drained asynchronously with `setImmediate`, never blocking API responses.
- **Bounded Crash Notification:** On `uncaughtException`, `unhandledRejection`, `server.shutdown_error`, or non-crash `server.shutdown_incomplete`, the server attempts at most one bounded email notification (3-second cap) before closing the transport and exiting with the existing non-zero exit code. Email failures or timeouts never keep a crashed process running.
- **No Recursion:** Internal alert failures are logged through a re-entrancy guard and never trigger another alert email. Late rejections after send timeouts are swallowed cleanly.
- **Secret Redaction:** Error text, route paths, and diagnostic context are sanitized using `server/redaction.ts` and additionally scrubbed against configured SMTP secrets, query strings, sensitive key names, and CR/LF control characters. Request bodies, cookies, authorization headers, and query parameters are never included.
- **Duplicate Suppression & Rate Limiting:** Alerts are fingerprinted (collapsing volatile UUIDs and numeric IDs), suppressed during a configurable cooldown window, and capped by a sliding-window rate limiter and bounded queue size.

## Monitored Events

| Event | Severity | Trigger |
| --- | --- | --- |
| `http.unhandled_error` | `HIGH` | Unexpected 5xx errors in Express global error middleware (4xx client errors are ignored) |
| `process.uncaught_exception` | `CRITICAL` | `process.on('uncaughtException')` |
| `process.unhandled_rejection` | `CRITICAL` | `process.on('unhandledRejection')` |
| `server.shutdown_error` | `HIGH` | Error thrown during bounded graceful shutdown |
| `server.shutdown_incomplete` | `HIGH` | Non-crash graceful shutdown ending incomplete or failed |

## Environment Variables

Configure these strictly on the server (never in `VITE_*` frontend variables or committed `.env` files):

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `VERIQ_ERROR_ALERT_ENABLED` | Yes (to send) | `false` | Must be `true` to enable email alerts |
| `SMTP_HOST` | Yes (when enabled) | — | Bare SMTP hostname (e.g. `smtp.gmail.com`, no scheme or path) |
| `SMTP_PORT` | No | `587` | SMTP port (`1`–`65535`; typically `587` STARTTLS or `465` implicit TLS) |
| `SMTP_SECURE` | No | `true` for port `465`, else `false` | Enable implicit TLS |
| `SMTP_USER` | Paired w/ `SMTP_PASS` | — | SMTP username |
| `SMTP_PASS` | Paired w/ `SMTP_USER` | — | SMTP password or app password (secret, never logged) |
| `VERIQ_ALERT_EMAIL_FROM` | Yes (when enabled) | — | Sender address (e.g. `VERIQ Alerts <alerts@example.com>`) |
| `VERIQ_ALERT_EMAIL_TO` | Yes (when enabled) | — | Comma-separated recipient email addresses (max 10) |
| `VERIQ_ERROR_ALERT_COOLDOWN_MS` | No | `300000` | Duplicate suppression cooldown per fingerprint (ms) |
| `VERIQ_ERROR_ALERT_RATE_LIMIT_MAX` | No | `10` | Maximum emails allowed per rate window |
| `VERIQ_ERROR_ALERT_RATE_LIMIT_WINDOW_MS` | No | `60000` | Rate-limit sliding window (ms) |
| `VERIQ_ERROR_ALERT_MAX_QUEUE` | No | `25` | Bounded in-memory async alert queue size |
| `SMTP_CONNECTION_TIMEOUT_MS` | No | `5000` | SMTP connection and greeting timeout (ms) |
| `SMTP_SEND_TIMEOUT_MS` | No | `5000` | SMTP send timeout (ms) |
| `VERIQ_SERVICE_NAME` | No | `VERIQ` | Service label included in alert email subjects |

## Setup Notes

- For Gmail SMTP, use `smtp.gmail.com`, port `465` (`SMTP_SECURE=true`) or `587` (`SMTP_SECURE=false`), and a dedicated App Password stored only in your deployment secret manager.
- Automated tests (`tests/errorEmailAlert.test.ts`) always mock the Nodemailer transport and never send real emails.
- Production SMTP delivery remains `CONFIGURATION PENDING` until valid server-side SMTP environment variables are configured in your hosting platform.
