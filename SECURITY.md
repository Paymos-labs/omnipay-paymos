# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in `paymos/omnipay-paymos`, please report it responsibly by emailing **security@paymos.io** rather than opening a public GitHub issue.

Please include:

- A clear description of the issue and affected component
- Steps to reproduce or a minimal proof of concept
- Expected versus observed security behavior

We will acknowledge receipt promptly and coordinate remediation and disclosure with you.

## Security Architecture Highlights

- **Single Canonical API Origin:** All Merchant API requests are locked to `https://api.paymos.io` unless explicit boolean `allowLoopbackHttp: true` is configured for local loopback testing.
- **No Redirect Following:** API HTTP calls reject 3xx responses fail-closed and bound response reads to 1 MiB.
- **Hosted Checkout Allowlist:** `PurchaseResponse` allows only `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`.
- **Constant-Time Webhook Verification:** `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) is verified over exact raw UTF-8 bytes before JSON parsing using `hash_equals()` across all `(secret, v1)` pairs with uniform RFC 9457 `application/problem+json; charset=utf-8` error envelopes.
- **Credential Hygiene:** API secrets, webhook secrets, and raw signing material are redacted in exceptions, `ProblemDetails`, and `__debugInfo()`.
