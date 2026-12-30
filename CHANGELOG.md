# Changelog

All notable changes to `paymos/omnipay-paymos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.3] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.2] - 2026-12-28

- fix(plugins): make CI and tests version-agnostic across 6 Tier-2 mirrors

## [1.0.1] - 2026-12-28

- fix(plugins): document cross-environment isolation releases for 9 newly onboarded mirrors

### Security
- Enforce strict active-environment (`live` vs `sandbox`) matching and strict boolean `is_test` verification across `Notification` status predicates and invoice transaction fetching.

## [1.0.0] - 2026-12-20

### Added
- Initial stable release of the Paymos Merchant API v1 driver for Omnipay v3 (`Omnipay\Paymos\Gateway`).
- `purchase()` (`POST /v1/invoices`) returning `PurchaseResponse` (`RedirectResponseInterface`) with strictly allowlisted Hosted Checkout URLs (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`).
- `fetchTransaction()` (`GET /v1/invoices/{invoiceId}`) mapping all 9 canonical wire `InvoiceStatus` values.
- `void()` and `cancelInvoice()` (`POST /v1/invoices/{invoiceId}/cancel` with empty body hash `""`).
- `refund()` (`POST /v1/refunds`) supporting `full` and `overpayment` server-calculated refunds with strict Payment-key enforcement and forbidden-field rejection.
- `acceptNotification()` (`NotificationInterface`) verifying raw `X-Webhook-Signature` in constant time before RFC 8259 JSON decoding, enforcing strict HTTP framing (`405`/`413`/`415`/`400`/`401`), dual-secret rotation, and mapping all 18 canonical Paymos webhook event types.
- `fetchServerTime()` performing strictly unsigned `GET /v1/time` without auth headers.
- Hardened core support library (`Catalog`, `Signer`, `WebhookVerifier`, `ProblemDetails`, and strictly `O(N)` `Redactor`).
- Full 20/20 conformance vector verification against Paymos SDK contract fixtures.
