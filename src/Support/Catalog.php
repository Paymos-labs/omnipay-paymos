<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Support;

use InvalidArgumentException;

/**
 * Canonical Paymos Merchant API v1 catalog, constants, Hosted Checkout URL allowlist,
 * monotonic invoice transition guard, and exact minor-unit amount formatter.
 *
 * Zero-drift alignment with Paymos Merchant API v1:
 * - Single shared API host (https://api.paymos.io) for Production and Sandbox
 * - 4 stablecoins (USDT, USDC, USD1, DAI; 2dp) strictly separate from gold-backed XAUT (6dp)
 * - 13 mainnet deposit networks vs 11 withdrawal / Payment Channel networks (NEAR & SUI deposit-only)
 * - 45 ISO 4217 fiat invoicing currencies (0dp, 2dp, 3dp)
 * - 9 canonical wire InvoiceStatus values + monotonic transition helper
 * - 18 canonical webhook event types
 * - 1.0% standard incoming processing fee (0.3% on request for high-volume merchants),
 *   0% Paymos withdrawal commission (disclosed subsidised network fee only)
 */
final class Catalog
{
    public const PACKAGE_VERSION = '1.0.2';
    public const USER_AGENT_PREFIX = 'paymos-omnipay/';

    /** Single canonical Merchant API v1 host shared by Production and Sandbox. */
    public const API_BASE_URL = 'https://api.paymos.io';

    /** Strict Hosted Checkout allowlist hosts and path prefixes. */
    public const CHECKOUT_HOSTS = [
        'checkout.paymos.io',
        'pay.paymos.io',
    ];
    public const CHECKOUT_INVOICE_PREFIX = 'https://checkout.paymos.io/invoice/';
    public const PAY_INVOICE_PREFIX = 'https://pay.paymos.io/i/';

    /** Canonical HTTP headers and auth scheme. */
    public const AUTHORIZATION_HEADER = 'Authorization';
    public const AUTHORIZATION_SCHEME = 'HMAC-SHA256';
    public const AUTHORIZATION_SCHEME_PREFIX = 'HMAC-SHA256 ';
    public const REQUEST_TIMESTAMP_HEADER = 'X-Request-Timestamp';
    public const WEBHOOK_SIGNATURE_HEADER = 'X-Webhook-Signature';

    /** RFC 9457 Problem Details constants. */
    public const PROBLEM_CONTENT_TYPE = 'application/problem+json; charset=utf-8';
    public const ERROR_CODES_DOCS_URL = 'https://paymos.io/docs/errors/codes';
    public const PROBLEM_TYPE_PREFIX = 'https://paymos.io/docs/errors/codes#';

    /** Operational defaults and limits. */
    public const DEFAULT_TIMEOUT_SECONDS = 15;
    public const MIN_TIMEOUT_SECONDS = 1;
    public const MAX_TIMEOUT_SECONDS = 120;
    public const MAX_RESPONSE_BYTES = 1048576; // 1 MiB
    public const MAX_WEBHOOK_BODY_BYTES = 1048576; // 1 MiB
    public const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
    public const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
    public const MAX_WEBHOOK_TOLERANCE_SECONDS = 86400;
    public const MAX_UNIX_TIMESTAMP = 999999999999;
    public const MAX_URL_LENGTH = 2048;

    /** Canonical fee percentages (decimal strings). */
    public const FEE_STANDARD_PERCENT = '1.0';
    public const FEE_ON_REQUEST_MIN_PERCENT = '0.3';
    public const WITHDRAWAL_COMMISSION_PERCENT = '0';

    /**
     * 4 supported stablecoins (2 invoice decimal places).
     *
     * @var list<string>
     */
    public const STABLECOINS = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
    ];

    /**
     * 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins).
     *
     * @var list<string>
     */
    public const GOLD_BACKED_ASSETS = [
        'XAUT',
    ];

    /**
     * All 5 supported settlement crypto assets: 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT.
     *
     * @var list<string>
     */
    public const CRYPTO_CURRENCIES = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
        'XAUT',
    ];

    /** @var array<string, int> */
    public const CRYPTO_MINOR_UNITS = [
        'USDT' => 2,
        'USDC' => 2,
        'USD1' => 2,
        'DAI'  => 2,
        'XAUT' => 6,
    ];

    /**
     * 13 mainnet networks supported for incoming invoice deposits.
     *
     * @var list<string>
     */
    public const DEPOSIT_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'NEAR',
        'SUI',
        'PLASMA',
    ];

    /**
     * 11 mainnet networks supported for outgoing withdrawals and Payment Channels
     * (NEAR and SUI are deposit-only).
     *
     * @var list<string>
     */
    public const WITHDRAWAL_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'PLASMA',
    ];

    /** @var list<string> */
    public const PAYMENT_CHANNEL_NETWORKS = self::WITHDRAWAL_NETWORKS;

    /** @var list<string> */
    public const DEPOSIT_ONLY_NETWORKS = [
        'NEAR',
        'SUI',
    ];

    /**
     * Exact 45 ISO 4217 fiat invoicing currencies and their minor-unit decimal places:
     * 4 zero-decimal, 2 three-decimal, and 39 two-decimal currencies.
     *
     * @var array<string, int>
     */
    public const FIAT_MINOR_UNITS = [
        // 0 decimal places (4)
        'JPY' => 0,
        'KRW' => 0,
        'VND' => 0,
        'CLP' => 0,
        // 3 decimal places (2)
        'BHD' => 3,
        'KWD' => 3,
        // 2 decimal places (39)
        'USD' => 2,
        'EUR' => 2,
        'GBP' => 2,
        'CHF' => 2,
        'CAD' => 2,
        'AUD' => 2,
        'NZD' => 2,
        'PLN' => 2,
        'CZK' => 2,
        'DKK' => 2,
        'SEK' => 2,
        'NOK' => 2,
        'HUF' => 2,
        'RUB' => 2,
        'UAH' => 2,
        'GEL' => 2,
        'CNY' => 2,
        'HKD' => 2,
        'INR' => 2,
        'IDR' => 2,
        'MYR' => 2,
        'PHP' => 2,
        'THB' => 2,
        'PKR' => 2,
        'SGD' => 2,
        'BRL' => 2,
        'MXN' => 2,
        'ARS' => 2,
        'TRY' => 2,
        'AED' => 2,
        'ILS' => 2,
        'NGN' => 2,
        'ZAR' => 2,
        'BDT' => 2,
        'BMD' => 2,
        'LKR' => 2,
        'MMK' => 2,
        'SAR' => 2,
        'TWD' => 2,
    ];

    /**
     * All 9 exact wire InvoiceStatus values.
     *
     * @var list<string>
     */
    public const INVOICE_STATUSES = [
        'awaiting_client',
        'awaiting_payment',
        'confirming',
        'underpaid_waiting',
        'paid',
        'paid_over',
        'underpaid',
        'expired',
        'cancelled',
    ];

    /** @var array<string, string> */
    public const INVOICE_STATUS_CATEGORIES = [
        'awaiting_client'   => 'open',
        'awaiting_payment'  => 'open',
        'confirming'        => 'open',
        'underpaid_waiting' => 'open',
        'paid'              => 'settled',
        'paid_over'         => 'settled',
        'underpaid'         => 'failed',
        'expired'           => 'failed',
        'cancelled'         => 'failed',
    ];

    /** @var list<string> */
    public const OPEN_INVOICE_STATUSES = [
        'awaiting_client',
        'awaiting_payment',
        'confirming',
        'underpaid_waiting',
    ];

    /** @var list<string> */
    public const SETTLED_INVOICE_STATUSES = [
        'paid',
        'paid_over',
    ];

    /** @var list<string> */
    public const FAILED_INVOICE_STATUSES = [
        'underpaid',
        'expired',
        'cancelled',
    ];

    /** @var list<string> */
    public const TERMINAL_INVOICE_STATUSES = [
        'paid',
        'paid_over',
        'underpaid',
        'expired',
        'cancelled',
    ];

    /**
     * Monotonic stage rank for open invoice statuses.
     *
     * @var array<string, int>
     */
    private const INVOICE_OPEN_RANK = [
        'awaiting_client'   => 10,
        'awaiting_payment'  => 20,
        'confirming'        => 30,
        'underpaid_waiting' => 35,
    ];

    /** @var list<string> */
    public const INVOICE_WEBHOOK_EVENTS = [
        'invoice.awaiting_payment',
        'invoice.confirming',
        'invoice.underpaid_waiting',
        'invoice.paid',
        'invoice.paid_over',
        'invoice.underpaid',
        'invoice.expired',
        'invoice.cancelled',
        'invoice.paid_late',
    ];

    /** @var list<string> */
    public const PAYMENT_CHANNEL_WEBHOOK_EVENTS = [
        'payment_channel.deposit.confirming',
        'payment_channel.deposit.confirmed',
        'payment_channel.deposit.reorged',
    ];

    /** @var list<string> */
    public const WITHDRAWAL_WEBHOOK_EVENTS = [
        'withdrawal.created',
        'withdrawal.processing',
        'withdrawal.completed',
        'withdrawal.failed',
        'withdrawal.cancelled',
        'withdrawal.completion_rewound',
    ];

    /**
     * All 18 canonical Paymos webhook event types.
     *
     * @var list<string>
     */
    public const WEBHOOK_EVENTS = [
        // Invoice (9)
        'invoice.awaiting_payment',
        'invoice.confirming',
        'invoice.underpaid_waiting',
        'invoice.paid',
        'invoice.paid_over',
        'invoice.underpaid',
        'invoice.expired',
        'invoice.cancelled',
        'invoice.paid_late',
        // Payment channel (3)
        'payment_channel.deposit.confirming',
        'payment_channel.deposit.confirmed',
        'payment_channel.deposit.reorged',
        // Withdrawal (6; invoice refunds emit withdrawal.* with data.type = "refund")
        'withdrawal.created',
        'withdrawal.processing',
        'withdrawal.completed',
        'withdrawal.failed',
        'withdrawal.cancelled',
        'withdrawal.completion_rewound',
    ];

    /** @var list<string> */
    public const REFUND_MODES = [
        'full',
        'overpayment',
    ];

    /** @var list<string> */
    public const REFUND_FORBIDDEN_FIELDS = [
        'amount',
        'currency',
        'network',
        'destination_address',
        'address',
        'parts',
    ];

    /** @var array<int, string> */
    public const HTTP_ERROR_CATEGORIES = [
        400 => 'validation',
        401 => 'authentication',
        403 => 'permission',
        404 => 'not_found',
        409 => 'conflict',
        410 => 'gone',
        429 => 'rate_limit',
        500 => 'server',
        503 => 'unavailable',
    ];

    /** @var array<int, string> */
    public const HTTP_STATUS_TITLES = [
        400 => 'Bad Request',
        401 => 'Unauthorized',
        403 => 'Forbidden',
        404 => 'Not Found',
        405 => 'Method Not Allowed',
        409 => 'Conflict',
        410 => 'Gone',
        413 => 'Payload Too Large',
        415 => 'Unsupported Media Type',
        422 => 'Unprocessable Content',
        429 => 'Too Many Requests',
        500 => 'Internal Server Error',
        502 => 'Bad Gateway',
        503 => 'Service Unavailable',
        504 => 'Gateway Timeout',
    ];

    private const CHECKOUT_URL_RE = '/\Ahttps:\/\/(?:checkout\.paymos\.io\/invoice|pay\.paymos\.io\/i)\/([A-Za-z0-9_-]{1,128})\z/';
    private const RESOURCE_ID_RE = '/\A[A-Za-z0-9_-]{1,128}\z/';
    private const PREFIXED_PROJECT_ID_RE = '/\Aprj_[A-Za-z0-9_-]{1,124}\z/';
    private const NON_NEGATIVE_DECIMAL_RE = '/\A(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\z/';

    public static function userAgent(): string
    {
        return self::USER_AGENT_PREFIX . self::PACKAGE_VERSION;
    }

    /**
     * @return list<string>
     */
    public static function fiatCurrencies(): array
    {
        return array_keys(self::FIAT_MINOR_UNITS);
    }

    /**
     * @return list<string>
     */
    public static function supportedCurrencies(): array
    {
        return array_merge(array_keys(self::FIAT_MINOR_UNITS), self::CRYPTO_CURRENCIES);
    }

    /**
     * Return true iff $currency is one of the 4 Paymos stablecoins (never XAUT).
     */
    public static function isStablecoin(mixed $currency): bool
    {
        return is_string($currency) && in_array($currency, self::STABLECOINS, true);
    }

    /**
     * Return true iff $currency is gold-backed XAUT.
     */
    public static function isGoldBackedAsset(mixed $currency): bool
    {
        return is_string($currency) && in_array($currency, self::GOLD_BACKED_ASSETS, true);
    }

    /**
     * Return true iff $currency is one of the 5 supported settlement crypto assets.
     */
    public static function isCryptoCurrency(mixed $currency): bool
    {
        return is_string($currency) && in_array($currency, self::CRYPTO_CURRENCIES, true);
    }

    /**
     * Return true iff $currency is one of the 45 supported ISO 4217 fiat codes.
     */
    public static function isFiatCurrency(mixed $currency): bool
    {
        return is_string($currency) && array_key_exists($currency, self::FIAT_MINOR_UNITS);
    }

    /**
     * Return true iff $currency is in Paymos's 50-currency allowlist (45 fiats + 4 stablecoins + XAUT).
     */
    public static function isSupportedCurrency(mixed $currency): bool
    {
        return self::isFiatCurrency($currency) || self::isCryptoCurrency($currency);
    }

    /**
     * Return exact invoice decimal places for $currency, or null if unsupported.
     */
    public static function currencyMinorUnits(mixed $currency): ?int
    {
        if (!is_string($currency)) {
            return null;
        }
        if (array_key_exists($currency, self::FIAT_MINOR_UNITS)) {
            return self::FIAT_MINOR_UNITS[$currency];
        }
        if (array_key_exists($currency, self::CRYPTO_MINOR_UNITS)) {
            return self::CRYPTO_MINOR_UNITS[$currency];
        }

        return null;
    }

    /**
     * Classify $currency as 'stablecoin', 'gold_backed', 'fiat', or 'unknown'.
     */
    public static function assetKind(mixed $currency): string
    {
        if (self::isStablecoin($currency)) {
            return 'stablecoin';
        }
        if (self::isGoldBackedAsset($currency)) {
            return 'gold_backed';
        }
        if (self::isFiatCurrency($currency)) {
            return 'fiat';
        }

        return 'unknown';
    }

    public static function isDepositNetwork(mixed $network): bool
    {
        return is_string($network) && in_array($network, self::DEPOSIT_NETWORKS, true);
    }

    public static function isWithdrawalNetwork(mixed $network): bool
    {
        return is_string($network) && in_array($network, self::WITHDRAWAL_NETWORKS, true);
    }

    public static function isPaymentChannelNetwork(mixed $network): bool
    {
        return self::isWithdrawalNetwork($network);
    }

    public static function isDepositOnlyNetwork(mixed $network): bool
    {
        return is_string($network) && in_array($network, self::DEPOSIT_ONLY_NETWORKS, true);
    }

    public static function isInvoiceStatus(mixed $status): bool
    {
        return is_string($status) && in_array($status, self::INVOICE_STATUSES, true);
    }

    public static function invoiceStatusCategory(mixed $status): string
    {
        if (!is_string($status)) {
            return 'unknown';
        }

        return self::INVOICE_STATUS_CATEGORIES[$status] ?? 'unknown';
    }

    public static function isTerminalInvoiceStatus(mixed $status): bool
    {
        return is_string($status) && in_array($status, self::TERMINAL_INVOICE_STATUSES, true);
    }

    /**
     * Monotonic InvoiceStatus transition helper.
     *
     * Rules:
     * - Unknown target status is always rejected.
     * - Initial transition ($from === null) allows any canonical InvoiceStatus.
     * - Idempotent same-status transitions ($from === $to) are allowed.
     * - Terminal statuses (paid, paid_over, underpaid, expired, cancelled) NEVER
     *   transition to a different status (no terminal-to-open regression, no settled<->failed flip).
     * - Open statuses progress forward monotonically (awaiting_client -> awaiting_payment ->
     *   confirming <-> underpaid_waiting -> any terminal status).
     */
    public static function canTransitionInvoiceStatus(?string $from, string $to): bool
    {
        if (!self::isInvoiceStatus($to)) {
            return false;
        }
        if ($from === null || $from === '') {
            return true;
        }
        if (!self::isInvoiceStatus($from)) {
            return false;
        }
        if ($from === $to) {
            return true;
        }
        if (self::isTerminalInvoiceStatus($from)) {
            return false;
        }
        if (self::isTerminalInvoiceStatus($to)) {
            return true;
        }
        // confirming <-> underpaid_waiting can cycle while a customer tops up an underpayment
        if (
            ($from === 'confirming' && $to === 'underpaid_waiting')
            || ($from === 'underpaid_waiting' && $to === 'confirming')
        ) {
            return true;
        }

        return (self::INVOICE_OPEN_RANK[$to] ?? 0) >= (self::INVOICE_OPEN_RANK[$from] ?? 0);
    }

    public static function isWebhookEvent(mixed $eventType): bool
    {
        return is_string($eventType) && in_array($eventType, self::WEBHOOK_EVENTS, true);
    }

    public static function httpErrorCategory(int $status): ?string
    {
        return self::HTTP_ERROR_CATEGORIES[$status] ?? null;
    }

    public static function defaultStatusTitle(int $status): string
    {
        return self::HTTP_STATUS_TITLES[$status] ?? ($status >= 500 ? 'Internal Server Error' : 'Bad Request');
    }

    /**
     * Strictly validate a Paymos resource ID (1..128 ASCII [A-Za-z0-9_-]).
     *
     * Preserves benign IDs such as inv_orders_live_1, orders_live_1, and task_live_1 while
     * rejecting anchored credential prefixes (pk_, rk_, sk_, rs_, whsec_, wgt_, even bare 3-char).
     *
     * @throws InvalidArgumentException
     */
    public static function validateInvoiceId(string $invoiceId): string
    {
        if (preg_match(self::RESOURCE_ID_RE, $invoiceId) !== 1) {
            throw new InvalidArgumentException(
                'invoice_id must be 1 to 128 ASCII letters, digits, underscores, or hyphens.'
            );
        }
        if (
            Redactor::containsAnchoredSecretPrefix($invoiceId)
            || Redactor::redactSecrets($invoiceId) !== $invoiceId
        ) {
            throw new InvalidArgumentException('invoice_id must never contain Paymos API or webhook keys.');
        }

        return $invoiceId;
    }

    /**
     * Strictly validate a prefixed prj_* project identifier.
     *
     * @throws InvalidArgumentException
     */
    public static function validateProjectId(string $projectId): string
    {
        if (preg_match(self::PREFIXED_PROJECT_ID_RE, $projectId) !== 1) {
            throw new InvalidArgumentException('project_id must start with "prj_" followed by 1..124 identifier characters.');
        }
        if (
            Redactor::containsAnchoredSecretPrefix($projectId)
            || Redactor::redactSecrets($projectId) !== $projectId
        ) {
            throw new InvalidArgumentException('project_id must never contain Paymos credentials.');
        }

        return $projectId;
    }

    /**
     * Strictly validate a Hosted Checkout URL against the exact Paymos allowlist:
     *   - https://checkout.paymos.io/invoice/{id}
     *   - https://pay.paymos.io/i/{id}
     *
     * Preserves inv_orders_live_1, orders_live_1, and task_live_1 while rejecting anchored
     * credential prefixes (pk_/rk_/sk_/rs_/whsec_/wgt_, even bare 3-char), non-HTTPS,
     * uppercase hosts, ports, userinfo, query strings, fragments, percent-encoding, and traversal.
     *
     * @throws InvalidArgumentException
     */
    public static function validateHostedCheckoutUrl(string $url): string
    {
        if ($url === '' || strlen($url) > self::MAX_URL_LENGTH) {
            throw new InvalidArgumentException(
                'Checkout payment_url must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.'
            );
        }
        if (preg_match('/\A[\x00-\x7F]*\z/', $url) !== 1 || Redactor::containsControlChar($url)) {
            throw new InvalidArgumentException('Checkout payment_url must be printable ASCII without controls.');
        }
        if (preg_match(self::CHECKOUT_URL_RE, $url, $matches) !== 1) {
            throw new InvalidArgumentException(
                'Checkout payment_url must strictly match https://checkout.paymos.io/invoice/{id} '
                . 'or https://pay.paymos.io/i/{id} with no query, fragment, port, userinfo, percent-encoding, or traversal.'
            );
        }

        self::validateInvoiceId($matches[1]);

        $parsed = parse_url($url);
        if (
            !is_array($parsed)
            || ($parsed['scheme'] ?? '') !== 'https'
            || !in_array((string) ($parsed['host'] ?? ''), self::CHECKOUT_HOSTS, true)
            || isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['port'])
            || isset($parsed['query'])
            || isset($parsed['fragment'])
        ) {
            throw new InvalidArgumentException('Checkout payment_url failed structural Hosted Checkout validation.');
        }

        return $url;
    }

    public static function isValidHostedCheckoutUrl(string $url): bool
    {
        try {
            self::validateHostedCheckoutUrl($url);

            return true;
        } catch (InvalidArgumentException) {
            return false;
        }
    }

    /**
     * Build a verified Hosted Checkout URL from a validated invoice ID.
     *
     * @throws InvalidArgumentException
     */
    public static function buildHostedCheckoutUrl(string $invoiceId, bool $short = false): string
    {
        $cleanId = self::validateInvoiceId($invoiceId);
        $prefix = $short ? self::PAY_INVOICE_PREFIX : self::CHECKOUT_INVOICE_PREFIX;

        return self::validateHostedCheckoutUrl($prefix . $cleanId);
    }

    public static function isValidNonNegativeDecimal(mixed $value): bool
    {
        return is_string($value) && preg_match(self::NON_NEGATIVE_DECIMAL_RE, $value) === 1;
    }

    public static function isValidPositiveDecimal(mixed $value): bool
    {
        return self::isValidNonNegativeDecimal($value) && preg_match('/[1-9]/', (string) $value) === 1;
    }

    /**
     * Format and validate a strictly positive invoice amount to exact minor units of $currency.
     *
     * @throws InvalidArgumentException
     */
    public static function formatAmountForCurrency(mixed $amount, string $currency): string
    {
        $cleanCurrency = strtoupper(trim($currency));
        $minorUnits = self::currencyMinorUnits($cleanCurrency);
        if ($minorUnits === null) {
            throw new InvalidArgumentException(
                'Unsupported currency: must be one of the 45 ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.'
            );
        }

        if (is_bool($amount)) {
            throw new InvalidArgumentException('Amount must be a numeric string, int, or float (not bool).');
        }

        if (is_string($amount)) {
            if ($amount === '' || $amount !== trim($amount) || !self::isValidPositiveDecimal($amount)) {
                throw new InvalidArgumentException('Amount must be a strictly positive canonical decimal string.');
            }
            $raw = $amount;
        } elseif (is_int($amount)) {
            if ($amount <= 0) {
                throw new InvalidArgumentException('Amount must be strictly positive.');
            }
            $raw = (string) $amount;
        } elseif (is_float($amount)) {
            if (!is_finite($amount) || $amount <= 0.0 || $amount >= 1e20) {
                throw new InvalidArgumentException('Amount must be a finite strictly positive number.');
            }
            $raw = number_format($amount, $minorUnits, '.', '');
            if (!self::isValidPositiveDecimal($raw)) {
                throw new InvalidArgumentException('Amount rounds to zero for currency precision.');
            }
        } else {
            throw new InvalidArgumentException('Amount must be a numeric string, int, or float.');
        }

        if (str_contains($raw, '.')) {
            [$intPart, $fracPart] = explode('.', $raw, 2);
            if ($minorUnits === 0) {
                if (trim($fracPart, '0') !== '') {
                    throw new InvalidArgumentException("Currency {$cleanCurrency} does not allow fractional minor units.");
                }

                return $intPart;
            }
            if (strlen($fracPart) > $minorUnits) {
                $trimmedFrac = rtrim($fracPart, '0');
                if (strlen($trimmedFrac) > $minorUnits) {
                    throw new InvalidArgumentException("Amount exceeds {$minorUnits} decimal places for {$cleanCurrency}.");
                }
                $fracPart = $trimmedFrac;
            }

            return $intPart . '.' . str_pad($fracPart, $minorUnits, '0', STR_PAD_RIGHT);
        }

        if ($minorUnits === 0) {
            return $raw;
        }

        return $raw . '.' . str_repeat('0', $minorUnits);
    }
}
