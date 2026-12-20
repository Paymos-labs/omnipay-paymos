# Omnipay: Paymos

**Paymos Merchant API v1 driver for the Omnipay v3 PHP payment processing library.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset. It supports **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimals) and gold-backed `XAUT` (6 invoice decimals)** across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA` — with `NEAR` and `SUI` deposit-only and 11 networks for withdrawals and Payment Channels) and **45 ISO 4217 fiat invoicing currencies**.

- Official API & SDK documentation: https://paymos.io/docs/server-sdks
- Webhook signature verification reference: https://paymos.io/docs/webhooks/verify
- Supported assets, networks, and fiat currencies: https://paymos.io/docs/supported-currencies
- Sandbox testing guide: https://paymos.io/docs/testing
- Error codes (RFC 9457 Problem Details): https://paymos.io/docs/errors/codes

## Installation

Install via Composer (PHP 8.1+ and `omnipay/common: ^3.2`):

```bash
composer require paymos/omnipay-paymos
```

## Configuration

Production (`pk_live_*` / `sk_live_*`) and Sandbox (`pk_test_*` / `sk_test_*`) share the single canonical API host `https://api.paymos.io`. Setting `testMode` cross-checks your API credentials so Sandbox mode requires `*_test_*` keys and Production mode requires `*_live_*` keys.

```php
<?php

use Omnipay\Omnipay;

$gateway = Omnipay::create('Paymos');
$gateway->initialize([
    'apiKey'                  => getenv('PAYMOS_API_KEY'),
    'apiSecret'               => getenv('PAYMOS_API_SECRET'),
    'projectId'               => getenv('PAYMOS_PROJECT_ID'),
    'webhookSecret'           => getenv('PAYMOS_WEBHOOK_SECRET'),
    'previousWebhookSecret'   => getenv('PAYMOS_PREVIOUS_WEBHOOK_SECRET') ?: '',
    'testMode'                => true, // true => pk_test_*/sk_test_*, false => pk_live_*/sk_live_*
    'webhookToleranceSeconds' => 300,
    'timeoutSeconds'          => 15,
]);
```

## Usage

### 1. Create a Hosted Checkout Invoice (`purchase`)

Hosted Checkout settles asynchronously: `isSuccessful()` returns `false` and `isRedirect()` returns `true` with a strictly allowlisted `GET` redirect URL (`https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`).

```php
$response = $gateway->purchase([
    'amount'        => '47.00',
    'currency'      => 'USD',
    'transactionId' => 'order-10042',
    'products'      => [
        [
            'title'       => 'Studio Pro',
            'description' => 'One-month access',
            'quantity'    => 2,
            'unit_amount' => '24.50',
        ],
    ],
])->send();

if ($response->isRedirect()) {
    $invoiceId = $response->getTransactionReference();
    $checkoutUrl = $response->getRedirectUrl();
    $response->redirect();
}
```

### 2. Fetch Invoice Status (`fetchTransaction`)

Maps all 9 canonical Paymos wire `InvoiceStatus` values (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`):

```php
$statusResponse = $gateway->fetchTransaction([
    'transactionReference' => $invoiceId,
])->send();

if ($statusResponse->isSuccessful()) {
    // Settled: wire status is 'paid' or 'paid_over'
} elseif ($statusResponse->isPending()) {
    // Open: awaiting_client, awaiting_payment, confirming, or underpaid_waiting
} elseif ($statusResponse->isUnderpaid()) {
    // Terminal underpaid invoice
} elseif ($statusResponse->isCancelled()) {
    // Terminal cancelled or expired invoice
}
```

### 3. Cancel an Unpaid Invoice (`void` / `cancelInvoice`)

Sends a signed `POST /v1/invoices/{invoiceId}/cancel` with an empty request body:

```php
$cancelResponse = $gateway->void([
    'transactionReference' => $invoiceId,
])->send();
```

### 4. Create a Refund (`refund`)

Paymos refunds are server-calculated and sent back to `first_sender` using a Payment key (`pk_live_*` or `pk_test_*`). Supported modes are `full` and `overpayment`:

```php
$refundResponse = $gateway->refund([
    'transactionReference' => $invoiceId,
    'mode'                 => 'full', // or 'overpayment'
    'transactionId'        => 'refund-order-10042',
])->send();

if ($refundResponse->isSuccessful()) {
    $withdrawalId = $refundResponse->getTransactionReference();
}
```

### 5. Verify Incoming Webhooks (`acceptNotification`)

Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) in constant time over the exact raw UTF-8 request bytes **before** decoding JSON, enforcing strict HTTP POST framing, a 1 MiB payload cap, `Content-Encoding` validation, replay tolerance (`0..86400s`), dual-secret rotation, and strict RFC 8259 duplicate-key rejection:

```php
use Omnipay\Common\Message\NotificationInterface;
use Omnipay\Paymos\Exception\WebhookException;

try {
    $notification = $gateway->acceptNotification()->send();

    if ($notification->getTransactionStatus() === NotificationInterface::STATUS_COMPLETED) {
        $reference = $notification->getTransactionReference();
        // Fulfill order idempotently using $notification->getEventId()
    } elseif ($notification->isPaidLate()) {
        // Late payment arrived after invoice closure — flag for manual review
    }
} catch (WebhookException $e) {
    $problem = $e->getProblemDetails()->toHttpResponse();
    http_response_code($problem['status']);
    foreach ($problem['headers'] as $name => $value) {
        header("{$name}: {$value}");
    }
    echo $problem['body'];
}
```

### 6. Fetch Canonical Server Time (`fetchServerTime`)

Executes a strictly unsigned `GET /v1/time` request (never attaches `Authorization` or `X-Request-Timestamp`):

```php
$timeResponse = $gateway->fetchServerTime()->send();
$serverUnixTime = $timeResponse->getTimestamp();
```

## Security Design

- **Canonical HMAC-SHA256 Signing:** Signs `{timestamp}\n{METHOD}\n{path}\n{query}\n{body_hash}` with `Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp: {unix}` (using empty string `""` for body-less requests).
- **Origin & Redirect Lock:** API calls are locked to `https://api.paymos.io` (loopback HTTP requires explicit strict boolean `allowLoopbackHttp: true`), never follow HTTP 3xx redirects, and cap response bodies at 1 MiB.
- **Hosted Checkout Allowlist:** `PurchaseResponse` accepts only `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`.
- **Constant-Time Webhook Verification:** Evaluates every `(secret, v1)` pair via `hash_equals()` without short-circuiting and fails closed with uniform RFC 9457 `application/problem+json; charset=utf-8` envelopes.
- **Linear-Time Secret Redaction:** Sanitized `ProblemDetails`, exceptions, and `__debugInfo()` prevent credential leakage in logs and dumps.

## Pricing & Fees

Paymos charges a standard **1.0%** incoming processing fee per settled transfer (configurable 0–100% payer pass-through; reduced down to **0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (disclosed subsidised network fee only). See https://paymos.io/pricing.

## Support & Security

- General support: support@paymos.io
- Security disclosures: security@paymos.io (see [SECURITY.md](SECURITY.md))

## License

MIT License. Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
