<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Tests;

use InvalidArgumentException;
use Omnipay\Paymos\Support\Catalog;
use Omnipay\Paymos\Support\Signer;
use PHPUnit\Framework\TestCase;

/**
 * Verifies Paymos canonical Catalog constants, Hosted Checkout URL allowlist,
 * monotonic InvoiceStatus transitions, API origin lock, testMode parity, and
 * 6-pass percent-decoded route/role/environment enforcement.
 */
final class CatalogAndSignerTest extends TestCase
{
    public function testCanonicalAssetNetworkFiatStatusAndEventCatalogs(): void
    {
        // 4 stablecoins strictly separate from gold-backed XAUT
        self::assertSame(['USDT', 'USDC', 'USD1', 'DAI'], Catalog::STABLECOINS);
        self::assertSame(['XAUT'], Catalog::GOLD_BACKED_ASSETS);
        self::assertTrue(Catalog::isStablecoin('USDT'));
        self::assertFalse(Catalog::isStablecoin('XAUT'));
        self::assertTrue(Catalog::isGoldBackedAsset('XAUT'));
        self::assertSame('stablecoin', Catalog::assetKind('USDC'));
        self::assertSame('gold_backed', Catalog::assetKind('XAUT'));
        self::assertSame('fiat', Catalog::assetKind('USD'));
        self::assertSame(2, Catalog::currencyMinorUnits('USDT'));
        self::assertSame(6, Catalog::currencyMinorUnits('XAUT'));

        // 13 mainnet deposit networks vs 11 withdrawal / Payment Channel networks (NEAR & SUI deposit-only)
        self::assertCount(13, Catalog::DEPOSIT_NETWORKS);
        self::assertCount(11, Catalog::WITHDRAWAL_NETWORKS);
        self::assertSame(Catalog::WITHDRAWAL_NETWORKS, Catalog::PAYMENT_CHANNEL_NETWORKS);
        self::assertSame(['NEAR', 'SUI'], Catalog::DEPOSIT_ONLY_NETWORKS);
        self::assertTrue(Catalog::isDepositNetwork('NEAR'));
        self::assertTrue(Catalog::isDepositNetwork('SUI'));
        self::assertFalse(Catalog::isWithdrawalNetwork('NEAR'));
        self::assertFalse(Catalog::isWithdrawalNetwork('SUI'));
        self::assertTrue(Catalog::isWithdrawalNetwork('PLASMA'));

        // Exact 45 ISO 4217 fiats (4x 0dp, 2x 3dp, 39x 2dp)
        self::assertCount(45, Catalog::FIAT_MINOR_UNITS);
        self::assertCount(50, Catalog::supportedCurrencies());
        foreach (['JPY', 'KRW', 'VND', 'CLP'] as $zeroDp) {
            self::assertSame(0, Catalog::currencyMinorUnits($zeroDp));
        }
        foreach (['BHD', 'KWD'] as $threeDp) {
            self::assertSame(3, Catalog::currencyMinorUnits($threeDp));
        }
        self::assertSame('1500', Catalog::formatAmountForCurrency('1500', 'JPY'));
        self::assertSame('12.345', Catalog::formatAmountForCurrency('12.345', 'KWD'));
        self::assertSame('0.012345', Catalog::formatAmountForCurrency('0.012345', 'XAUT'));
        self::assertSame('10.50', Catalog::formatAmountForCurrency('10.5', 'USDT'));

        // 9 canonical wire InvoiceStatus values and 18 canonical webhook events
        self::assertCount(9, Catalog::INVOICE_STATUSES);
        self::assertCount(18, Catalog::WEBHOOK_EVENTS);
        self::assertCount(9, Catalog::INVOICE_WEBHOOK_EVENTS);
        self::assertCount(3, Catalog::PAYMENT_CHANNEL_WEBHOOK_EVENTS);
        self::assertCount(6, Catalog::WITHDRAWAL_WEBHOOK_EVENTS);
    }

    public function testMonotonicInvoiceStatusTransitions(): void
    {
        self::assertTrue(Catalog::canTransitionInvoiceStatus(null, 'awaiting_client'));
        self::assertTrue(Catalog::canTransitionInvoiceStatus('awaiting_client', 'awaiting_payment'));
        self::assertTrue(Catalog::canTransitionInvoiceStatus('awaiting_payment', 'confirming'));
        self::assertTrue(Catalog::canTransitionInvoiceStatus('confirming', 'underpaid_waiting'));
        self::assertTrue(Catalog::canTransitionInvoiceStatus('underpaid_waiting', 'confirming'));
        self::assertTrue(Catalog::canTransitionInvoiceStatus('confirming', 'paid'));
        self::assertTrue(Catalog::canTransitionInvoiceStatus('confirming', 'paid_over'));
        self::assertTrue(Catalog::canTransitionInvoiceStatus('paid', 'paid')); // idempotent

        // Never regress open states backwards or mutate terminal states
        self::assertFalse(Catalog::canTransitionInvoiceStatus('confirming', 'awaiting_client'));
        self::assertFalse(Catalog::canTransitionInvoiceStatus('paid', 'confirming'));
        self::assertFalse(Catalog::canTransitionInvoiceStatus('paid', 'cancelled'));
        self::assertFalse(Catalog::canTransitionInvoiceStatus('expired', 'paid'));
        self::assertFalse(Catalog::canTransitionInvoiceStatus('cancelled', 'paid_over'));
        self::assertFalse(Catalog::canTransitionInvoiceStatus('underpaid', 'paid'));
        self::assertFalse(Catalog::canTransitionInvoiceStatus('awaiting_client', 'unknown_state'));
    }

    public function testHostedCheckoutUrlAllowlistPreservesBenignIdsAndRejectsCredentials(): void
    {
        foreach ([
            'https://checkout.paymos.io/invoice/inv_orders_live_1',
            'https://checkout.paymos.io/invoice/orders_live_1',
            'https://checkout.paymos.io/invoice/task_live_1',
            'https://pay.paymos.io/i/inv_74BPZFhr9qy9Uz2fbRkdJX',
        ] as $allowed) {
            self::assertTrue(Catalog::isValidHostedCheckoutUrl($allowed), "Should allow {$allowed}");
            self::assertSame($allowed, Catalog::validateHostedCheckoutUrl($allowed));
        }

        foreach ([
            'http://checkout.paymos.io/invoice/inv_1',
            'https://CHECKOUT.PAYMOS.IO/invoice/inv_1',
            'https://checkout.paymos.io:443/invoice/inv_1',
            'https://' . 'paymos.io/pay/inv_1',
            'https://' . 'paymos.io/i/inv_1',
            'https://evil.example/invoice/inv_1',
            'https://checkout.paymos.io/invoice/inv_1?next=evil',
            'https://checkout.paymos.io/invoice/inv_1#frag',
            'https://user@checkout.paymos.io/invoice/inv_1',
            'https://checkout.paymos.io/invoice/pk_',
            'https://checkout.paymos.io/invoice/rk_',
            'https://checkout.paymos.io/invoice/sk_',
            'https://checkout.paymos.io/invoice/rs_',
            'https://checkout.paymos.io/invoice/whsec_',
            'https://checkout.paymos.io/invoice/wgt_',
            'https://checkout.paymos.io/invoice/inv_pk_test_1',
            'https://checkout.paymos.io/invoice/inv_1%2F..%2Fadmin',
        ] as $rejected) {
            self::assertFalse(Catalog::isValidHostedCheckoutUrl($rejected), "Should reject {$rejected}");
        }
    }

    public function testStrictApiOriginLockAndLoopbackValidation(): void
    {
        self::assertSame('https://api.paymos.io', Signer::validateApiBaseUrl('https://api.paymos.io'));
        self::assertSame('https://api.paymos.io', Signer::validateApiBaseUrl('https://api.paymos.io/'));
        self::assertSame('http://127.0.0.1:8080', Signer::validateApiBaseUrl('http://127.0.0.1:8080', true));
        self::assertSame('http://localhost:8080', Signer::validateApiBaseUrl('http://localhost:8080/', true));
        self::assertSame('http://[::1]:8080', Signer::validateApiBaseUrl('http://[::1]:8080', true));

        // Non-bool allowLoopbackHttp fails closed
        foreach ([1, 'true', '1', null] as $nonBool) {
            try {
                Signer::validateApiBaseUrl('http://127.0.0.1:8080', $nonBool);
                self::fail('Expected InvalidArgumentException for non-bool allowLoopbackHttp');
            } catch (InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }

        // Loopback denied by default and disguised loopback / bad origins always rejected
        foreach ([
            ['http://127.0.0.1:8080', false],
            ['http://api.paymos.io', true],
            ['https://evil.example', true],
            ['http://0177.0.0.1:8080', true],
            ['http://0x7f000001:8080', true],
            ['http://2130706433:8080', true],
            ['http://[::ffff:127.0.0.1]:8080', true],
            ['http://user@127.0.0.1:8080', true],
            ['http://127.0.0.1:0', true],
            ['http://127.0.0.1:65536', true],
            ['http://127.0.0.1:080', true],
            ['http://127.0.0.1:8080/v1', true],
            ['https://api.paymos.io/v1', false],
        ] as [$url, $allowLoopback]) {
            try {
                Signer::validateApiBaseUrl($url, $allowLoopback);
                self::fail("Expected rejection for baseUrl={$url}");
            } catch (InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testTestModeParityAndSixPassRouteRoleValidation(): void
    {
        $liveKey = 'pk_' . 'live_abc';
        $liveSec = 'sk_' . 'live_sec';
        $testKey = 'pk_test_abc';
        $testSec = 'sk_test_sec';
        $payoutTestKey = 'rk_test_abc';

        // testMode parity succeeds when aligned
        self::assertSame('sandbox', Signer::validateTestModeParity(true, $testKey, $testSec)['environment']);
        self::assertSame('live', Signer::validateTestModeParity(false, $liveKey, $liveSec)['environment']);

        // testMode mismatch fails closed
        foreach ([
            [true, $liveKey, $liveSec],
            [false, $testKey, $testSec],
            [true, $testKey, $liveSec],
            [false, 'wgt_public_123', $liveSec],
        ] as [$mode, $k, $s]) {
            try {
                Signer::validateTestModeParity($mode, $k, $s);
                self::fail('Expected testMode/credential parity failure');
            } catch (InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }

        // /v1/time* and /v1/sandbox/time* are unsigned and MUST NOT be signed (even 6-pass percent-encoded)
        foreach ([
            '/v1/time',
            '/v1/sandbox/time',
            '/v1/%74ime',
            '/v1/%252525252574ime',
            '/v1/sandbox/%74ime',
        ] as $unsignedPath) {
            self::assertTrue(Signer::isUnsignedRoute($unsignedPath), "Expected unsigned: {$unsignedPath}");
            try {
                Signer::signRequest($testKey, $testSec, 1700000000, 'GET', $unsignedPath);
                self::fail("Must reject signing unsigned path {$unsignedPath}");
            } catch (InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }

        // /v1/sandbox/balances requires rk_test_* (rejects pk_test_*)
        $signedBal = Signer::signRequest($payoutTestKey, $testSec, 1700000000, 'GET', '/v1/sandbox/balances');
        self::assertStringStartsWith('HMAC-SHA256 rk_test_abc:', $signedBal['authorization']);
        try {
            Signer::signRequest($testKey, $testSec, 1700000000, 'GET', '/v1/sandbox/balances');
            self::fail('Expected pk_test_* rejection on /v1/sandbox/balances');
        } catch (InvalidArgumentException) {
            self::addToAssertionCount(1);
        }

        // Reject matrix params ';', '//', traversal, >6 passes, and foreign anchored prefixes
        foreach ([
            '/v1/invoices;foo=bar',
            '/v1/invoices%3Bfoo=bar',
            '/v1//invoices',
            '/v1/invoices/../balances',
            '/v1/invoices/pk_',
            '/v1/invoices/sk_test_leak',
            '/v1/%2525252525252574ime', // 7 passes
        ] as $badPath) {
            try {
                Signer::signRequest($testKey, $testSec, 1700000000, 'GET', $badPath);
                self::fail("Expected path rejection for {$badPath}");
            } catch (InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }
}
