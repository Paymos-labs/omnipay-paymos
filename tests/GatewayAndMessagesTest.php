<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Tests;

use GuzzleHttp\Psr7\Response;
use Money\Currency;
use Money\Money;
use Omnipay\Common\Exception\InvalidRequestException;
use Omnipay\Common\Http\ClientInterface;
use Omnipay\Common\Message\NotificationInterface;
use Omnipay\Common\Message\RedirectResponseInterface;
use Omnipay\Omnipay;
use Omnipay\Paymos\Exception\ApiException;
use Omnipay\Paymos\Exception\WebhookException;
use Omnipay\Paymos\Gateway;
use Omnipay\Paymos\Support\Catalog;
use Omnipay\Paymos\Support\Redactor;
use Omnipay\Paymos\Support\Signer;
use Omnipay\Paymos\Support\WebhookVerifier;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;
use ReflectionMethod;
use ReflectionProperty;
use RuntimeException;
use Symfony\Component\HttpFoundation\Request as HttpRequest;

/**
 * End-to-end Omnipay v3 Gateway & Message tests using Omnipay::create('Paymos')
 * and a recording mock ClientInterface.
 */
final class GatewayAndMessagesTest extends TestCase
{
    private const API_KEY = 'pk_test_key';
    private const API_SECRET = 'sk_test_secret';
    private const PAYOUT_KEY = 'rk_test_key';
    private const WEBHOOK_SECRET = 'whsec_test_secret';
    private const TIMESTAMP = 1700000000;

    /**
     * @param list<ResponseInterface> $responses
     * @return array{0:Gateway, 1:object}
     */
    private function createGatewayWithMock(array $responses, ?HttpRequest $httpRequest = null): array
    {
        $recorder = new class ($responses) implements ClientInterface {
            /** @var list<array{method:string, uri:string, headers:array<string, string>, body:?string}> */
            public array $requests = [];
            /** @var list<ResponseInterface> */
            private array $queue;

            /** @param list<ResponseInterface> $responses */
            public function __construct(array $responses)
            {
                $this->queue = $responses;
            }

            public function request($method, $uri, array $headers = [], $body = null, $protocolVersion = '1.1'): ResponseInterface
            {
                $this->requests[] = [
                    'method'  => (string) $method,
                    'uri'     => (string) $uri,
                    'headers' => $headers,
                    'body'    => is_string($body) ? $body : null,
                ];
                if ($this->queue === []) {
                    throw new \RuntimeException('Mock HTTP queue exhausted.');
                }

                return array_shift($this->queue);
            }
        };

        /** @var Gateway $gateway */
        $gateway = Omnipay::create('Paymos', $recorder, $httpRequest ?? new HttpRequest());
        $gateway->initialize([
            'apiKey'        => self::API_KEY,
            'apiSecret'     => self::API_SECRET,
            'webhookSecret' => self::WEBHOOK_SECRET,
            'projectId'     => 'prj_1',
            'testMode'      => true,
        ]);

        return [$gateway, $recorder];
    }

    public function testOmnipayFactoryAndDefaultParameterGettersSetters(): void
    {
        $gateway = Omnipay::create('Paymos');
        self::assertInstanceOf(Gateway::class, $gateway);
        self::assertSame('Paymos', $gateway->getName());
        self::assertSame('Paymos', $gateway->getShortName());
        self::assertTrue($gateway->supportsPurchase());
        self::assertTrue($gateway->supportsFetchTransaction());
        self::assertTrue($gateway->supportsVoid());
        self::assertTrue($gateway->supportsRefund());
        self::assertTrue($gateway->supportsAcceptNotification());

        $defaults = $gateway->getDefaultParameters();
        foreach (['apiKey', 'apiSecret', 'webhookSecret', 'previousWebhookSecret', 'testMode', 'baseUrl', 'allowLoopbackHttp', 'webhookToleranceSeconds', 'timeoutSeconds'] as $key) {
            self::assertArrayHasKey($key, $defaults);
            $getter = 'get' . ucfirst($key);
            $setter = 'set' . ucfirst($key);
            self::assertTrue(method_exists($gateway, $getter), "Missing {$getter}");
            self::assertTrue(method_exists($gateway, $setter), "Missing {$setter}");
            $gateway->{$setter}($defaults[$key]);
            self::assertSame($defaults[$key], $gateway->{$getter}());
        }

        // __debugInfo never leaks secrets
        $gateway->setApiKey(self::API_KEY);
        $gateway->setApiSecret(self::API_SECRET);
        $gateway->setWebhookSecret(self::WEBHOOK_SECRET);
        $dump = json_encode($gateway->__debugInfo(), JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString(self::API_SECRET, $dump);
        self::assertStringNotContainsString(self::WEBHOOK_SECRET, $dump);
        self::assertStringContainsString('pk_test_****', $dump);
    }

    public function testPurchaseCreatesRedirectInvoiceAndRejectsUntrustedRedirectUrl(): void
    {
        $okBody = json_encode([
            'invoice_id'  => 'inv_orders_live_1',
            'project_id'  => 'prj_1',
            'status'      => 'awaiting_client',
            'is_final'    => false,
            'is_test'     => true,
            'payment_url' => 'https://checkout.paymos.io/invoice/inv_orders_live_1',
            'order'       => [
                'external_id' => 'order-42',
                'amount'      => '0.012345',
                'currency'    => 'XAUT',
            ],
        ], JSON_THROW_ON_ERROR);

        [$gateway, $recorder] = $this->createGatewayWithMock([
            new Response(201, ['Content-Type' => 'application/json'], $okBody),
        ]);

        $req = $gateway->purchase([
            'amount'           => '0.012345',
            'currency'         => 'XAUT',
            'transactionId'    => 'order-42',
            'network'          => 'ERC20',
            'requestTimestamp' => self::TIMESTAMP,
            'items'            => [
                ['name' => 'Gold Vault', 'description' => '1 unit', 'quantity' => 1, 'price' => '0.012345'],
            ],
        ]);
        $reqData = $req->getData();
        self::assertArrayNotHasKey('apiKey', $reqData);
        self::assertArrayNotHasKey('apiSecret', $reqData);
        self::assertSame('0.012345', $reqData['amount']);
        self::assertSame('XAUT', $reqData['currency']);

        $res = $req->send();
        self::assertInstanceOf(RedirectResponseInterface::class, $res);
        self::assertFalse($res->isSuccessful()); // Hosted Checkout is async
        self::assertTrue($res->isRedirect());
        self::assertTrue($res->isPending());
        self::assertSame('GET', $res->getRedirectMethod());
        self::assertSame('https://checkout.paymos.io/invoice/inv_orders_live_1', $res->getRedirectUrl());
        self::assertSame([], $res->getRedirectData());
        self::assertSame('inv_orders_live_1', $res->getTransactionReference());
        self::assertSame('order-42', $res->getTransactionId());

        self::assertCount(1, $recorder->requests);
        self::assertSame('POST', $recorder->requests[0]['method']);
        self::assertSame('https://api.paymos.io/v1/invoices', $recorder->requests[0]['uri']);
        self::assertStringStartsWith('HMAC-SHA256 pk_test_key:', $recorder->requests[0]['headers']['Authorization']);
        self::assertSame((string) self::TIMESTAMP, $recorder->requests[0]['headers']['X-Request-Timestamp']);

        // Untrusted redirect URL fails closed with ApiException
        $evilBody = json_encode([
            'invoice_id'  => 'inv_evil_1',
            'status'      => 'awaiting_client',
            'payment_url' => 'https://evil.example/invoice/inv_evil_1',
        ], JSON_THROW_ON_ERROR);
        [$gatewayEvil] = $this->createGatewayWithMock([
            new Response(201, ['Content-Type' => 'application/json'], $evilBody),
        ]);
        try {
            $gatewayEvil->purchase(['amount' => '10.00', 'currency' => 'USD'])->send();
            self::fail('Expected ApiException for untrusted redirect URL');
        } catch (ApiException $e) {
            self::assertSame('invalid_redirect_url', $e->getErrorCode());
        }
    }

    public function testFetchTransactionMapsAllNineWireInvoiceStatuses(): void
    {
        $cases = [
            // status, isSuccessful, isPending, isCancelled, isUnderpaid, isTerminal
            ['awaiting_client', false, true, false, false, false],
            ['awaiting_payment', false, true, false, false, false],
            ['confirming', false, true, false, false, false],
            ['underpaid_waiting', false, true, false, false, false],
            ['paid', true, false, false, false, true],
            ['paid_over', true, false, false, false, true],
            ['underpaid', false, false, false, true, true],
            ['expired', false, false, true, false, true],
            ['cancelled', false, false, true, false, true],
        ];
        self::assertCount(count(Catalog::INVOICE_STATUSES), $cases);

        $responses = [];
        foreach ($cases as [$status]) {
            $responses[] = new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'invoice_id'  => 'inv_status_' . $status,
                'project_id'  => 'prj_1',
                'status'      => $status,
                'is_test'     => true,
                'payment_url' => 'https://pay.paymos.io/i/inv_status_' . $status,
                'order'       => ['external_id' => 'ext_' . $status],
            ], JSON_THROW_ON_ERROR));
        }

        [$gateway] = $this->createGatewayWithMock($responses);
        foreach ($cases as [$status, $expSuccess, $expPending, $expCancel, $expUnderpaid, $expTerminal]) {
            $res = $gateway->fetchTransaction(['transactionReference' => 'inv_status_' . $status])->send();
            self::assertSame($status, $res->getInvoiceStatus());
            self::assertSame($expSuccess, $res->isSuccessful(), "isSuccessful mismatch for {$status}");
            self::assertSame($expPending, $res->isPending(), "isPending mismatch for {$status}");
            self::assertSame($expCancel, $res->isCancelled(), "isCancelled mismatch for {$status}");
            self::assertSame($expUnderpaid, $res->isUnderpaid(), "isUnderpaid mismatch for {$status}");
            self::assertSame($expTerminal, $res->isTerminal(), "isTerminal mismatch for {$status}");
        }
    }

    public function testVoidCancelInvoiceSendsJsonReasonAndSignedBody(): void
    {
        $cancelJson = json_encode([
            'invoice_id' => 'inv_74BPZFhr9qy9Uz2fbRkdJX',
            'status'     => 'cancelled',
        ], JSON_THROW_ON_ERROR);

        [$gateway, $recorder] = $this->createGatewayWithMock([
            new Response(200, ['Content-Type' => 'application/json'], $cancelJson),
            new Response(200, ['Content-Type' => 'application/json'], $cancelJson),
        ]);

        // Default reason keeps Omnipay void()/cancelInvoice() ergonomic while sending valid JSON {"reason": ...}
        $res = $gateway->cancelInvoice([
            'transactionReference' => 'inv_74BPZFhr9qy9Uz2fbRkdJX',
            'requestTimestamp'     => self::TIMESTAMP,
        ])->send();

        self::assertTrue($res->isSuccessful());
        self::assertTrue($res->isCancelled());
        self::assertSame('inv_74BPZFhr9qy9Uz2fbRkdJX', $res->getTransactionReference());
        $expectedDefaultBody = '{"reason":"Cancelled by merchant"}';
        self::assertSame($expectedDefaultBody, $recorder->requests[0]['body']);
        self::assertSame('application/json; charset=utf-8', $recorder->requests[0]['headers']['Content-Type']);
        $expectedDefaultSig = Signer::signRequest(
            self::API_KEY,
            self::API_SECRET,
            self::TIMESTAMP,
            'POST',
            '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
            '',
            $expectedDefaultBody,
            Catalog::API_BASE_URL,
            false,
            true
        );
        self::assertSame($expectedDefaultSig['authorization'], $recorder->requests[0]['headers']['Authorization']);

        // Explicit custom reason
        $customRes = $gateway->cancelInvoice([
            'transactionReference' => 'inv_74BPZFhr9qy9Uz2fbRkdJX',
            'reason'               => 'Customer requested cancellation',
            'requestTimestamp'     => self::TIMESTAMP,
        ])->send();
        self::assertTrue($customRes->isCancelled());
        self::assertSame('{"reason":"Customer requested cancellation"}', $recorder->requests[1]['body']);
        self::assertSame('application/json; charset=utf-8', $recorder->requests[1]['headers']['Content-Type']);

        // Reject blank, control-char, >500 char, non-string, and credential-bearing reasons
        foreach (['', '   ', "bad\nreason", str_repeat('a', 501), 'sk_test_leaked', 123] as $badReason) {
            try {
                $gateway->cancelInvoice([
                    'transactionReference' => 'inv_74BPZFhr9qy9Uz2fbRkdJX',
                    'reason'               => $badReason,
                ])->getData();
                self::fail('Expected InvalidRequestException for invalid cancel reason');
            } catch (InvalidRequestException $e) {
                self::assertNull($e->getPrevious());
            }
        }
    }

    public function testRefundSucceedsWithPaymentKeyAndRejectsPayoutKey(): void
    {
        $refundJson = json_encode([
            'withdrawal_id' => 'wdr_ref_1',
            'invoice_id'    => 'inv_1',
            'mode'          => 'full',
            'amount'        => '10.50',
            'currency'      => 'USDT',
            'network'       => 'TON',
            'status'        => 'created',
            'first_sender'  => 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA',
            'created_at'    => self::TIMESTAMP,
            'type'          => 'refund',
            'project_id'    => 'prj_1',
        ], JSON_THROW_ON_ERROR);

        [$gateway] = $this->createGatewayWithMock([
            new Response(201, ['Content-Type' => 'application/json'], $refundJson),
        ]);
        $gateway->setCurrency('USD'); // Gateway default currency must not break refund()

        $res = $gateway->refund([
            'transactionReference' => 'inv_1',
            'mode'                 => 'full',
            'transactionId'        => 'refund-order-1',
        ])->send();
        self::assertTrue($res->isSuccessful());
        self::assertTrue($res->isPending());
        self::assertSame('wdr_ref_1', $res->getTransactionReference());
        self::assertSame('inv_1', $res->getInvoiceId());
        self::assertSame('full', $res->getRefundMode());
        self::assertSame('10.50', $res->getAmount());
        self::assertSame('USDT', $res->getCurrency());
        self::assertSame('TON', $res->getNetwork());

        // Payout key (rk_test_*) is strictly rejected on POST /v1/refunds
        [$payoutGw] = $this->createGatewayWithMock([]);
        $payoutGw->setApiKey(self::PAYOUT_KEY);
        try {
            $payoutGw->refund(['transactionReference' => 'inv_1', 'mode' => 'full'])->send();
            self::fail('Expected InvalidRequestException when using rk_* key for /v1/refunds');
        } catch (InvalidRequestException) {
            self::addToAssertionCount(1);
        }
    }

    public function testAcceptNotificationMapsAllEighteenCanonicalWebhookEvents(): void
    {
        $expected = [
            'invoice.awaiting_payment'           => NotificationInterface::STATUS_PENDING,
            'invoice.confirming'                 => NotificationInterface::STATUS_PENDING,
            'invoice.underpaid_waiting'          => NotificationInterface::STATUS_PENDING,
            'invoice.paid'                       => NotificationInterface::STATUS_COMPLETED,
            'invoice.paid_over'                  => NotificationInterface::STATUS_COMPLETED,
            'invoice.underpaid'                  => NotificationInterface::STATUS_FAILED,
            'invoice.expired'                    => NotificationInterface::STATUS_FAILED,
            'invoice.cancelled'                  => NotificationInterface::STATUS_FAILED,
            'invoice.paid_late'                  => NotificationInterface::STATUS_PENDING,
            'payment_channel.deposit.confirming' => NotificationInterface::STATUS_PENDING,
            'payment_channel.deposit.confirmed'  => NotificationInterface::STATUS_COMPLETED,
            'payment_channel.deposit.reorged'    => NotificationInterface::STATUS_FAILED,
            'withdrawal.created'                 => NotificationInterface::STATUS_PENDING,
            'withdrawal.processing'              => NotificationInterface::STATUS_PENDING,
            'withdrawal.completed'               => NotificationInterface::STATUS_COMPLETED,
            'withdrawal.failed'                  => NotificationInterface::STATUS_FAILED,
            'withdrawal.cancelled'               => NotificationInterface::STATUS_FAILED,
            'withdrawal.completion_rewound'      => NotificationInterface::STATUS_FAILED,
        ];
        self::assertCount(18, $expected);

        foreach ($expected as $eventType => $expectedStatus) {
            $data = str_starts_with($eventType, 'invoice.')
                ? ['invoice_id' => 'inv_ev_1', 'project_id' => 'prj_1', 'is_test' => true]
                : (str_starts_with($eventType, 'withdrawal.')
                    ? ['withdrawal_id' => 'wdr_ev_1', 'project_id' => 'prj_1', 'type' => 'refund', 'is_test' => true]
                    : ['id' => 'pcd_ev_1', 'project_id' => 'prj_1', 'is_test' => true]);

            $rawBody = json_encode([
                'event_id'    => 'evt_' . str_replace('.', '_', $eventType),
                'event_type'  => $eventType,
                'version'     => 1,
                'occurred_at' => self::TIMESTAMP,
                'data'        => $data,
            ], JSON_THROW_ON_ERROR);
            $sig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::TIMESTAMP, $rawBody);

            $httpRequest = HttpRequest::create(
                '/webhooks/paymos',
                'POST',
                [],
                [],
                [],
                ['CONTENT_TYPE' => 'application/json', 'HTTP_X_WEBHOOK_SIGNATURE' => $sig],
                $rawBody
            );
            [$gateway] = $this->createGatewayWithMock([], $httpRequest);

            $notif = $gateway->acceptNotification(['nowSeconds' => self::TIMESTAMP])->send();
            self::assertInstanceOf(NotificationInterface::class, $notif);
            self::assertSame($expectedStatus, $notif->getTransactionStatus(), "Status mismatch for {$eventType}");
            self::assertTrue($notif->isKnownEventType());
            self::assertTrue($notif->isTest());
            if ($eventType === 'invoice.paid_late') {
                self::assertTrue($notif->isPaidLate());
                self::assertFalse($notif->isSuccessful());
            }
            if ($eventType === 'withdrawal.completed') {
                self::assertTrue($notif->isRefund());
                self::assertSame('wdr_ev_1', $notif->getTransactionReference());
            }
        }

        // Invalid signature throws WebhookException with RFC 9457 ProblemDetails
        $badReq = HttpRequest::create('/webhooks/paymos', 'POST', [], [], [], ['HTTP_X_WEBHOOK_SIGNATURE' => 't=1700000000,v1=' . str_repeat('0', 64)], '{}');
        [$gwBad] = $this->createGatewayWithMock([], $badReq);
        try {
            $gwBad->acceptNotification(['nowSeconds' => self::TIMESTAMP])->send();
            self::fail('Expected WebhookException on bad signature');
        } catch (WebhookException $e) {
            self::assertSame(401, $e->getHttpStatus());
            self::assertSame('application/problem+json; charset=utf-8', $e->getProblemDetails()->getHeaders()['Content-Type']);
        }
    }

    public function testFetchServerTimeIsStrictlyUnsignedAndHttpSafetyGuardsHold(): void
    {
        [$gateway, $recorder] = $this->createGatewayWithMock([
            new Response(200, ['Content-Type' => 'application/json'], '{"server_time":1700000042}'),
            new Response(302, ['Location' => 'https://evil.example/steal'], ''),
            new Response(200, ['Content-Type' => 'application/json'], str_repeat('a', Catalog::MAX_RESPONSE_BYTES + 10)),
            new Response(409, ['Content-Type' => 'application/problem+json'], json_encode([
                'type'   => 'about:blank',
                'title'  => 'Conflict',
                'status' => 409,
                'detail' => 'Duplicate order with leaked ' . self::API_SECRET,
                'code'   => 'conflict',
                'field'  => 'external_order_id',
            ], JSON_THROW_ON_ERROR)),
        ]);

        // 1. Strictly unsigned GET /v1/time (ZERO Authorization or X-Request-Timestamp headers!)
        $timeRes = $gateway->fetchServerTime()->send();
        self::assertTrue($timeRes->isSuccessful());
        self::assertSame(1700000042, $timeRes->getTimestamp());
        self::assertSame('GET', $recorder->requests[0]['method']);
        self::assertSame('https://api.paymos.io/v1/time', $recorder->requests[0]['uri']);
        self::assertArrayNotHasKey('Authorization', $recorder->requests[0]['headers']);
        self::assertArrayNotHasKey('X-Request-Timestamp', $recorder->requests[0]['headers']);

        // 2. 3xx redirect response rejected fail-closed
        try {
            $gateway->fetchTransaction(['transactionReference' => 'inv_1'])->send();
            self::fail('Expected ApiException on 302 redirect');
        } catch (ApiException $e) {
            self::assertSame('redirect_not_allowed', $e->getErrorCode());
        }

        // 3. >1 MiB response body rejected fail-closed
        try {
            $gateway->fetchTransaction(['transactionReference' => 'inv_1'])->send();
            self::fail('Expected ApiException on >1 MiB response');
        } catch (ApiException $e) {
            self::assertSame('response_too_large', $e->getErrorCode());
        }

        // 4. Upstream RFC 9457 error parsed & secret redacted
        $errRes = $gateway->purchase(['amount' => '10.00', 'currency' => 'USD'])->send();
        self::assertFalse($errRes->isSuccessful());
        self::assertFalse($errRes->isRedirect());
        self::assertSame(409, $errRes->getStatusCode());
        self::assertSame('conflict', $errRes->getCode());
        self::assertNotNull($errRes->getProblemDetails());
        self::assertStringNotContainsString(self::API_SECRET, (string) $errRes->getMessage());

        // 5. Strict runtime type/range checks on allowLoopbackHttp, timeoutSeconds, webhookToleranceSeconds
        [$gwStrict] = $this->createGatewayWithMock([]);
        $gwStrict->setBaseUrl('http://127.0.0.1:8080');
        $gwStrict->setAllowLoopbackHttp('true');
        try {
            $gwStrict->fetchServerTime()->send();
            self::fail('Expected InvalidRequestException for non-bool allowLoopbackHttp');
        } catch (InvalidRequestException) {
            self::addToAssertionCount(1);
        }

        [$gwTimeout] = $this->createGatewayWithMock([]);
        $gwTimeout->setTimeoutSeconds(0);
        try {
            $gwTimeout->fetchServerTime()->send();
            self::fail('Expected InvalidRequestException for out-of-range timeoutSeconds');
        } catch (InvalidRequestException) {
            self::addToAssertionCount(1);
        }

        [$gwTol] = $this->createGatewayWithMock([]);
        $gwTol->setWebhookToleranceSeconds(99999);
        try {
            $gwTol->acceptNotification(['httpMethod' => 'POST', 'headers' => [], 'rawBody' => '{}'])->send();
            self::fail('Expected InvalidRequestException for out-of-range webhookToleranceSeconds');
        } catch (InvalidRequestException) {
            self::addToAssertionCount(1);
        }
    }

    public function testPurchaseAmountIntegerMinorUnitsAndMoneyCurrencyValidation(): void
    {
        [$gateway] = $this->createGatewayWithMock([]);

        // C-1: amountInteger uses exact minor units (no 100x..1,000,000x overcharge!)
        self::assertSame('10.50', $gateway->purchase(['amountInteger' => 1050, 'currency' => 'USD'])->getData()['amount']);
        self::assertSame('0.012345', $gateway->purchase(['amountInteger' => 12345, 'currency' => 'XAUT'])->getData()['amount']);
        self::assertSame('1000', $gateway->purchase(['amountInteger' => 1000, 'currency' => 'JPY'])->getData()['amount']);
        self::assertSame('1.500', $gateway->purchase(['amountInteger' => 1500, 'currency' => 'KWD'])->getData()['amount']);
        self::assertSame('0.05', $gateway->purchase(['amountInteger' => 5, 'currency' => 'USDT'])->getData()['amount']);

        // Major-unit amount via setAmount() still formats major units
        self::assertSame('10.00', $gateway->purchase(['amount' => 10, 'currency' => 'USD'])->getData()['amount']);
        self::assertSame('49.99', $gateway->purchase(['amount' => '49.99', 'currency' => 'USD'])->getData()['amount']);

        // MoneyPHP objects format exact minor units and reject currency mismatch
        self::assertSame('10.50', $gateway->purchase(['money' => new Money('1050', new Currency('USD'))])->getData()['amount']);
        self::assertSame('0.012345', $gateway->purchase(['money' => new Money('12345', new Currency('XAUT'))])->getData()['amount']);
        self::assertSame('1000', $gateway->purchase(['money' => new Money('1000', new Currency('JPY'))])->getData()['amount']);
        self::assertSame('1.500', $gateway->purchase(['money' => new Money('1500', new Currency('KWD'))])->getData()['amount']);

        // Money currency mismatch MUST throw InvalidRequestException in BOTH parameter orders
        try {
            $req = $gateway->purchase(['money' => new Money('1050', new Currency('USD'))]);
            $req->setCurrency('EUR');
            $req->getData();
            self::fail('Expected InvalidRequestException for Money currency mismatch (money then currency)');
        } catch (InvalidRequestException $e) {
            self::assertNull($e->getPrevious());
        }
        try {
            $gateway->purchase([
                'currency' => 'EUR',
                'money'    => new Money('1050', new Currency('USD')),
            ])->getData();
            self::fail('Expected InvalidRequestException for Money currency mismatch (currency then money)');
        } catch (InvalidRequestException $e) {
            self::assertNull($e->getPrevious());
        }

        // amountInteger <= 0 and non-positive Money MUST throw InvalidRequestException
        foreach ([0, -1, -1050] as $badInt) {
            try {
                $gateway->purchase(['amountInteger' => $badInt, 'currency' => 'USD'])->getData();
                self::fail("Expected InvalidRequestException for amountInteger={$badInt}");
            } catch (InvalidRequestException $e) {
                self::assertNull($e->getPrevious());
            }
        }
        foreach (['0', '-50'] as $badMoney) {
            try {
                $gateway->purchase(['money' => new Money($badMoney, new Currency('USD'))])->getData();
                self::fail("Expected InvalidRequestException for Money({$badMoney})");
            } catch (InvalidRequestException $e) {
                self::assertNull($e->getPrevious());
            }
        }
    }

    public function testAcceptNotificationSymfonyStreamBoundRepeatCallOverridesAndNullHeaders(): void
    {
        $validPayload = json_encode([
            'event_id'    => 'evt_stream_1',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::TIMESTAMP,
            'data'        => ['invoice_id' => 'inv_stream_1', 'project_id' => 'prj_1', 'is_test' => true],
        ], JSON_THROW_ON_ERROR);
        $validSig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::TIMESTAMP, $validPayload);

        // H-5: Repeated getData() on the same AcceptNotificationRequest succeeds using bounded cache
        $streamOk = fopen('php://temp', 'r+');
        self::assertIsResource($streamOk);
        fwrite($streamOk, $validPayload);
        rewind($streamOk);
        $okReq = HttpRequest::create(
            '/webhooks/paymos',
            'POST',
            [],
            [],
            [],
            ['CONTENT_TYPE' => 'application/json', 'HTTP_X_WEBHOOK_SIGNATURE' => $validSig],
            $streamOk
        );
        [$gwOk] = $this->createGatewayWithMock([], $okReq);
        $notifReq = $gwOk->acceptNotification(['nowSeconds' => self::TIMESTAMP]);
        $first = $notifReq->getData();
        $second = $notifReq->getData();
        self::assertSame($first, $second);
        self::assertSame('evt_stream_1', $first['event_id']);
        fclose($streamOk);

        // H-5: Oversized stream WITHOUT Content-Length stops reading at MAX_BODY_BYTES + 1 (no full 4 MiB read)
        $bigStream = fopen('php://temp', 'r+');
        self::assertIsResource($bigStream);
        $chunk64k = str_repeat('x', 65536);
        for ($i = 0; $i < 64; $i++) { // 4 MiB
            fwrite($bigStream, $chunk64k);
        }
        rewind($bigStream);
        $bigReq = HttpRequest::create(
            '/webhooks/paymos',
            'POST',
            [],
            [],
            [],
            ['HTTP_X_WEBHOOK_SIGNATURE' => $validSig],
            $bigStream
        );
        [$gwBig] = $this->createGatewayWithMock([], $bigReq);
        try {
            $gwBig->acceptNotification(['nowSeconds' => self::TIMESTAMP])->send();
            self::fail('Expected 413 for oversized stream');
        } catch (WebhookException $e) {
            self::assertSame(413, $e->getHttpStatus());
            self::assertLessThanOrEqual(WebhookVerifier::MAX_BODY_BYTES + 1, ftell($bigStream));
        }
        fclose($bigStream);

        // H-5: Oversized declared Content-Length fails 413 BEFORE opening/reading stream
        $preStream = fopen('php://temp', 'r+');
        self::assertIsResource($preStream);
        fwrite($preStream, str_repeat('y', 1024));
        rewind($preStream);
        $preReq = HttpRequest::create(
            '/webhooks/paymos',
            'POST',
            [],
            [],
            [],
            [
                'HTTP_X_WEBHOOK_SIGNATURE' => $validSig,
                'CONTENT_LENGTH'           => (string) (WebhookVerifier::MAX_BODY_BYTES + 500),
                'HTTP_CONTENT_ENCODING'    => 'gzip',
            ],
            $preStream
        );
        [$gwPre] = $this->createGatewayWithMock([], $preReq);
        try {
            $gwPre->acceptNotification(['nowSeconds' => self::TIMESTAMP])->send();
            self::fail('Expected 413 before reading stream');
        } catch (WebhookException $e) {
            self::assertSame(413, $e->getHttpStatus());
            self::assertSame(0, ftell($preStream));
        }
        fclose($preStream);

        // H-4: Symfony Request QUERY_STRING semicolon / percent-encoded / POST body _METHOD & %5fmethod -> 405
        $overrideRequests = [
            HttpRequest::create('/webhooks/paymos?foo=1;_method=DELETE', 'POST', [], [], [], ['HTTP_X_WEBHOOK_SIGNATURE' => $validSig], $validPayload),
            HttpRequest::create('/webhooks/paymos?%5fmethod=DELETE', 'POST', [], [], [], ['HTTP_X_WEBHOOK_SIGNATURE' => $validSig], $validPayload),
            HttpRequest::create('/webhooks/paymos?%255fmethod=DELETE', 'POST', [], [], [], ['HTTP_X_WEBHOOK_SIGNATURE' => $validSig], $validPayload),
            HttpRequest::create('/webhooks/paymos', 'POST', ['_METHOD' => 'DELETE'], [], [], ['HTTP_X_WEBHOOK_SIGNATURE' => $validSig], $validPayload),
            HttpRequest::create('/webhooks/paymos', 'POST', ['%5fmethod' => 'DELETE'], [], [], ['HTTP_X_WEBHOOK_SIGNATURE' => $validSig], $validPayload),
        ];
        foreach ($overrideRequests as $idx => $ovReq) {
            [$gwOv] = $this->createGatewayWithMock([], $ovReq);
            try {
                $gwOv->acceptNotification(['nowSeconds' => self::TIMESTAMP])->send();
                self::fail("Expected 405 for H-4 Symfony override #{$idx}");
            } catch (WebhookException $e) {
                self::assertSame(405, $e->getHttpStatus(), "Expected 405 for H-4 Symfony override #{$idx}");
                self::assertSame('POST', $e->getProblemDetails()->getHeaders()['Allow']);
            }
        }

        // L-4: Symfony HeaderBag null / empty array values must map to '' (not be silently dropped)
        $nullCeReq = HttpRequest::create(
            '/webhooks/paymos',
            'POST',
            [],
            [],
            [],
            ['HTTP_X_WEBHOOK_SIGNATURE' => $validSig],
            $validPayload
        );
        $nullCeReq->headers->set('Content-Encoding', null);
        [$gwNullCe] = $this->createGatewayWithMock([], $nullCeReq);
        try {
            $gwNullCe->acceptNotification(['nowSeconds' => self::TIMESTAMP])->send();
            self::fail('Expected 415 for null Content-Encoding header');
        } catch (WebhookException $e) {
            self::assertSame(415, $e->getHttpStatus());
        }

        $emptyCeReq = HttpRequest::create(
            '/webhooks/paymos',
            'POST',
            [],
            [],
            [],
            ['HTTP_X_WEBHOOK_SIGNATURE' => $validSig],
            $validPayload
        );
        $emptyCeReq->headers->set('Content-Encoding', []);
        [$gwEmptyCe] = $this->createGatewayWithMock([], $emptyCeReq);
        try {
            $gwEmptyCe->acceptNotification(['nowSeconds' => self::TIMESTAMP])->send();
            self::fail('Expected 415 for empty-array Content-Encoding header');
        } catch (WebhookException $e) {
            self::assertSame(415, $e->getHttpStatus());
        }
    }

    public function testPurchaseAndRefundValidationEdgeCasesM1L1L2(): void
    {
        [$gateway] = $this->createGatewayWithMock([]);

        // M-1: Unicode format chars & non-ASCII outer whitespace rejected on externalOrderId & clientId
        $badStrings = [
            "ord\u{200B}1",
            "ord\u{202E}1",
            "\u{FEFF}ord1",
            "\u{00A0}ord1",
            "ord1\u{3000}",
        ];
        foreach ($badStrings as $bad) {
            foreach (['externalOrderId', 'clientId'] as $field) {
                try {
                    $gateway->purchase(['amount' => '10.00', 'currency' => 'USD', $field => $bad])->getData();
                    self::fail("Expected InvalidRequestException for PurchaseRequest {$field}");
                } catch (InvalidRequestException $e) {
                    self::assertNull($e->getPrevious());
                }
            }
            try {
                $gateway->refund(['transactionReference' => 'inv_1', 'mode' => 'full', 'externalOrderId' => $bad])->getData();
                self::fail('Expected InvalidRequestException for RefundRequest externalOrderId');
            } catch (InvalidRequestException $e) {
                self::assertNull($e->getPrevious());
            }
        }

        // B9-13 / L-1: customerFeePercent strictly validates integer 0..100 and serializes as JSON integer
        foreach ([['0', 0], ['50', 50], ['100', 100], [0, 0], [50, 50], [100, 100]] as [$goodFee, $expectedInt]) {
            $data = $gateway->purchase([
                'amount'             => '10.00',
                'currency'           => 'USD',
                'customerFeePercent' => $goodFee,
            ])->getData();
            self::assertSame($expectedInt, $data['customer_fee_percent']);
            self::assertStringContainsString('"customer_fee_percent":' . $expectedInt, json_encode($data, JSON_THROW_ON_ERROR));
        }
        foreach ([' 50 ', "\u{00A0}50", "50\u{200B}", '', '05', '12.5', '100.00', '100.000000000000001', '100.01', '101', -1, 101, 12.5, 50.0, true, false, INF, NAN] as $badFee) {
            try {
                $gateway->purchase([
                    'amount'             => '10.00',
                    'currency'           => 'USD',
                    'customerFeePercent' => $badFee,
                ])->getData();
                self::fail('Expected InvalidRequestException for invalid customerFeePercent');
            } catch (InvalidRequestException $e) {
                self::assertNull($e->getPrevious());
            }
        }

        // L-2: RefundRequest defaults mode to 'full' ONLY when null (rejects ''); rejects ANY non-null forbidden field incl. parts => []
        $defaultModeData = $gateway->refund(['transactionReference' => 'inv_1'])->getData();
        self::assertSame('full', $defaultModeData['mode']);

        try {
            $gateway->refund(['transactionReference' => 'inv_1', 'mode' => ''])->getData();
            self::fail('Expected InvalidRequestException for empty refund mode');
        } catch (InvalidRequestException) {
            self::addToAssertionCount(1);
        }

        foreach ([
            ['parts' => []],
            ['amount' => ''],
            ['currency' => ''],
            ['network' => ''],
            ['destination_address' => ''],
            ['destinationAddress' => ''],
            ['address' => ''],
        ] as $forbiddenOpt) {
            try {
                $gateway->refund(array_merge(['transactionReference' => 'inv_1', 'mode' => 'full'], $forbiddenOpt))->getData();
                self::fail('Expected InvalidRequestException for non-null forbidden refund field');
            } catch (InvalidRequestException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testRequestDebugInfoRecursivelySanitizesNestedHeadersAndSecrets(): void
    {
        [$gateway] = $this->createGatewayWithMock([]);
        $sigVal = 't=1700000000,v1=' . str_repeat('c', 64);
        $deepNested = ['a' => ['b' => ['c' => ['d' => ['e' => ['f' => ['g' => ['h' => ['i' => 'deep']]]]]]]]];

        $req = $gateway->acceptNotification([
            'headers' => [
                'X-Webhook-Signature' => $sigVal,
                'Authorization'       => 'HMAC-SHA256 pk_test_key:secretSigValue99',
                'Cookie'              => 'session=supersecretcookie',
                'X-Custom-Note'       => 'leaked ' . self::WEBHOOK_SECRET . ' inside note',
                ['X-Api-Token', 'topSecretToken99'],
            ],
            'queryParams' => $deepNested,
        ]);

        $debug = $req->__debugInfo();
        $encoded = json_encode($debug, JSON_THROW_ON_ERROR);

        self::assertStringNotContainsString(self::API_SECRET, $encoded);
        self::assertStringNotContainsString(self::WEBHOOK_SECRET, $encoded);
        self::assertStringNotContainsString($sigVal, $encoded);
        self::assertStringNotContainsString('secretSigValue99', $encoded);
        self::assertStringNotContainsString('supersecretcookie', $encoded);
        self::assertStringNotContainsString('topSecretToken99', $encoded);
        self::assertSame(Redactor::REDACTED, $debug['parameters']['headers']['X-Webhook-Signature']);
        self::assertSame(Redactor::REDACTED, $debug['parameters']['headers']['Authorization']);
        self::assertSame(Redactor::REDACTED, $debug['parameters']['headers']['Cookie']);
        self::assertStringContainsString(Redactor::REDACTED, $debug['parameters']['headers']['X-Custom-Note']);
        self::assertSame(['X-Api-Token', Redactor::REDACTED], $debug['parameters']['headers'][0]);
        self::assertStringContainsString('[TRUNCATED]', $encoded);
    }

    public function testAcceptNotificationResponseEventFamilyReferenceAndRefundDetection(): void
    {
        [$gateway] = $this->createGatewayWithMock([]);

        $makeNotif = static function (Gateway $gw, string $eventType, array $data): \Omnipay\Paymos\Message\AcceptNotificationResponse {
            $body = json_encode([
                'event_id'    => 'evt_m3_' . str_replace('.', '_', $eventType),
                'event_type'  => $eventType,
                'version'     => 1,
                'occurred_at' => self::TIMESTAMP,
                'data'        => array_merge(['project_id' => 'prj_1', 'is_test' => true], $data),
            ], JSON_THROW_ON_ERROR);
            $sig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::TIMESTAMP, $body);

            return $gw->acceptNotification([
                'httpMethod' => 'POST',
                'headers'    => ['X-Webhook-Signature' => $sig],
                'rawBody'    => $body,
                'nowSeconds' => self::TIMESTAMP,
            ])->send();
        };

        // refund_friendly (both type='refund' and invoice_id present)
        $refFriendly = $makeNotif($gateway, 'withdrawal.completed', [
            'withdrawal_id' => 'wdr_2',
            'invoice_id'    => 'inv_1',
            'type'          => 'refund',
        ]);
        self::assertSame('wdr_2', $refFriendly->getTransactionReference());
        self::assertSame('inv_1', $refFriendly->getInvoiceId());
        self::assertTrue($refFriendly->isRefund());

        // refund_raw (no type field, invoice_id present on withdrawal.*)
        $refRaw = $makeNotif($gateway, 'withdrawal.completed', [
            'withdrawal_id' => 'wdr_2',
            'invoice_id'    => 'inv_1',
        ]);
        self::assertSame('wdr_2', $refRaw->getTransactionReference());
        self::assertSame('inv_1', $refRaw->getInvoiceId());
        self::assertTrue($refRaw->isRefund());

        // Regular non-refund withdrawal
        $regularWdr = $makeNotif($gateway, 'withdrawal.completed', [
            'withdrawal_id' => 'wdr_9',
            'invoice_id'    => null,
            'type'          => 'withdrawal',
        ]);
        self::assertSame('wdr_9', $regularWdr->getTransactionReference());
        self::assertNull($regularWdr->getInvoiceId());
        self::assertFalse($regularWdr->isRefund());

        // Payment channel deposit prioritizes 'id'
        $pcDep = $makeNotif($gateway, 'payment_channel.deposit.confirmed', [
            'id'         => 'pcd_1',
            'invoice_id' => 'inv_unrelated',
        ]);
        self::assertSame('pcd_1', $pcDep->getTransactionReference());
        self::assertFalse($pcDep->isRefund());

        // Invoice event prioritizes 'invoice_id'
        $invPaid = $makeNotif($gateway, 'invoice.paid', [
            'invoice_id'    => 'inv_1',
            'withdrawal_id' => 'wdr_other',
            'id'            => 'id_other',
        ]);
        self::assertSame('inv_1', $invPaid->getTransactionReference());
        self::assertSame('inv_1', $invPaid->getInvoiceId());
        self::assertFalse($invPaid->isRefund());
    }

    public function testGatewayRebuildsDefaultHttpClientOnTimeoutChangeAndPreservesCustomClient(): void
    {
        $gwClientProp = new ReflectionProperty($gw = new Gateway(), 'httpClient');
        $gwClientProp->setAccessible(true);
        $reqClientProp = new ReflectionProperty(\Omnipay\Common\Message\AbstractRequest::class, 'httpClient');
        $reqClientProp->setAccessible(true);

        $initialClient = $gwClientProp->getValue($gw);
        self::assertInstanceOf(ClientInterface::class, $initialClient);

        // Changing timeoutSeconds via setTimeoutSeconds() rebuilds the default client
        $gw->setTimeoutSeconds(5);
        $afterSetClient = $gwClientProp->getValue($gw);
        self::assertNotSame($initialClient, $afterSetClient);

        // Setting the same timeout again reuses the existing client
        $gw->setTimeoutSeconds(5);
        self::assertSame($afterSetClient, $gwClientProp->getValue($gw));

        // initialize() with a new timeoutSeconds rebuilds the default client
        $gw->initialize(['timeoutSeconds' => 9]);
        $afterInitClient = $gwClientProp->getValue($gw);
        self::assertNotSame($afterSetClient, $afterInitClient);

        // Per-request timeoutSeconds override gets a distinct client without mutating gateway's client
        $reqSame = $gw->purchase(['amount' => '10.00', 'currency' => 'USD']);
        self::assertSame($afterInitClient, $reqClientProp->getValue($reqSame));

        $reqOverride = $gw->purchase(['amount' => '10.00', 'currency' => 'USD', 'timeoutSeconds' => 30]);
        self::assertNotSame($afterInitClient, $reqClientProp->getValue($reqOverride));
        self::assertSame($afterInitClient, $gwClientProp->getValue($gw));

        // Custom injected client is NEVER overwritten by setTimeoutSeconds / initialize / createRequest / refund
        $customClient = $this->createMock(ClientInterface::class);
        $customGw = new Gateway($customClient, new HttpRequest());
        $customGw->setTimeoutSeconds(5);
        $customGw->initialize(['timeoutSeconds' => 25]);
        self::assertSame($customClient, $gwClientProp->getValue($customGw));
        self::assertSame($customClient, $reqClientProp->getValue($customGw->purchase(['timeoutSeconds' => 40])));
        self::assertSame($customClient, $reqClientProp->getValue($customGw->refund(['timeoutSeconds' => 40])));
    }

    public function testStreamReadFailurePreSizeCheckNoPreviousExceptionAndAllCurrencies(): void
    {
        // M-5: Throwing stream read -> sanitized ApiException 502 transport_error (zero raw exception leak)
        $throwingStream = $this->createMock(StreamInterface::class);
        $throwingStream->method('getSize')->willReturn(128);
        $throwingStream->method('isSeekable')->willReturn(false);
        $throwingStream->method('eof')->willReturn(false);
        $throwingStream->method('read')->willThrowException(new RuntimeException('raw socket leak ' . self::API_SECRET));

        $throwingResponse = $this->createMock(ResponseInterface::class);
        $throwingResponse->method('getStatusCode')->willReturn(200);
        $throwingResponse->method('getBody')->willReturn($throwingStream);

        // M-5: Oversized stream reported by getSize() fails BEFORE calling read()
        $oversizedStream = $this->createMock(StreamInterface::class);
        $oversizedStream->method('getSize')->willReturn(Catalog::MAX_RESPONSE_BYTES + 1);
        $oversizedStream->expects(self::never())->method('read');

        $oversizedResponse = $this->createMock(ResponseInterface::class);
        $oversizedResponse->method('getStatusCode')->willReturn(200);
        $oversizedResponse->method('getBody')->willReturn($oversizedStream);

        [$gw] = $this->createGatewayWithMock([$throwingResponse, $oversizedResponse]);

        try {
            $gw->fetchServerTime()->send();
            self::fail('Expected ApiException on throwing stream read');
        } catch (ApiException $e) {
            self::assertSame(502, $e->getHttpStatus());
            self::assertSame('transport_error', $e->getErrorCode());
            self::assertStringNotContainsString(self::API_SECRET, $e->getMessage());
            self::assertStringNotContainsString('raw socket leak', $e->getMessage());
            self::assertNull($e->getPrevious());
        }

        try {
            $gw->fetchServerTime()->send();
            self::fail('Expected ApiException on oversized stream getSize()');
        } catch (ApiException $e) {
            self::assertSame(502, $e->getHttpStatus());
            self::assertSame('response_too_large', $e->getErrorCode());
        }

        // M-5: InvalidRequestException throws across requests pass null as $previous
        foreach ([
            static fn() => $gw->fetchTransaction(['transactionReference' => 'bad id!'])->getData(),
            static fn() => $gw->cancelInvoice(['transactionReference' => 'bad id!'])->getData(),
            static fn() => $gw->refund(['transactionReference' => 'bad id!'])->getData(),
            static fn() => $gw->purchase(['projectId' => 'bad_proj', 'amount' => '10.00', 'currency' => 'USD'])->getData(),
        ] as $call) {
            try {
                $call();
                self::fail('Expected InvalidRequestException');
            } catch (InvalidRequestException $e) {
                self::assertNull($e->getPrevious());
            }
        }

        // L-4: getCurrencies() resolves all 45 Paymos fiats (exact minor units) + all 5 Paymos cryptos
        $req = $gw->purchase();
        $getCurrMethod = new ReflectionMethod($req, 'getCurrencies');
        $getCurrMethod->setAccessible(true);
        /** @var \Money\Currencies $currencies */
        $currencies = $getCurrMethod->invoke($req);

        foreach (Catalog::FIAT_MINOR_UNITS as $code => $expectedMinor) {
            $c = new Currency($code);
            self::assertTrue($currencies->contains($c), "Missing fiat currency {$code}");
            self::assertSame($expectedMinor, $currencies->subunitFor($c), "Subunit mismatch for {$code}");
        }
        foreach (Catalog::CRYPTO_MINOR_UNITS as $code => $expectedMinor) {
            $c = new Currency($code);
            self::assertTrue($currencies->contains($c), "Missing crypto currency {$code}");
            self::assertSame($expectedMinor, $currencies->subunitFor($c), "Subunit mismatch for {$code}");
        }
    }

    public function testEnvironmentIsolationAndStrictBooleanIsTestFailClosed(): void
    {
        $makeLiveGateway = function (array $responses = []): Gateway {
            [$gw] = $this->createGatewayWithMock($responses);
            $gw->initialize([
                'apiKey'        => 'pk_live_key',
                'apiSecret'     => 'sk_live_secret',
                'webhookSecret' => self::WEBHOOK_SECRET,
                'projectId'     => 'prj_live_1',
                'testMode'      => false,
            ]);

            return $gw;
        };

        $sendNotif = static function (Gateway $gw, array $eventData): \Omnipay\Paymos\Message\AcceptNotificationResponse {
            $body = json_encode([
                'event_id'    => 'evt_env_1',
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => self::TIMESTAMP,
                'data'        => $eventData,
            ], JSON_THROW_ON_ERROR);
            $sig = WebhookVerifier::buildSignatureHeader(self::WEBHOOK_SECRET, self::TIMESTAMP, $body);

            return $gw->acceptNotification([
                'httpMethod' => 'POST',
                'headers'    => ['X-Webhook-Signature' => $sig],
                'rawBody'    => $body,
                'nowSeconds' => self::TIMESTAMP,
            ])->send();
        };

        $liveGw = $makeLiveGateway();

        // 1. Live gateway accepts matching live invoice.paid
        $okLive = $sendNotif($liveGw, [
            'invoice_id' => 'inv_live_ok',
            'project_id' => 'prj_live_1',
            'status'     => 'paid',
            'is_test'    => false,
        ]);
        self::assertTrue($okLive->isSuccessful());
        self::assertSame(NotificationInterface::STATUS_COMPLETED, $okLive->getTransactionStatus());
        self::assertFalse($okLive->isTest());

        // 2. Live gateway rejects sandbox invoice.paid (is_test: true) with 403 environment_mismatch
        try {
            $sendNotif($liveGw, [
                'invoice_id' => 'inv_sb_attack',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => true,
            ]);
            self::fail('Expected 403 WebhookException for sandbox webhook in live gateway');
        } catch (WebhookException $e) {
            self::assertSame(403, $e->getHttpStatus());
            self::assertSame('environment_mismatch', $e->getProblemDetails()->getCode());
        }

        // 3. Live gateway rejects missing, null, int, and string is_test fail-closed with 400 invalid_payload
        foreach ([
            ['invoice_id' => 'inv_missing', 'project_id' => 'prj_live_1', 'status' => 'paid'],
            ['invoice_id' => 'inv_null', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => null],
            ['invoice_id' => 'inv_int0', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => 0],
            ['invoice_id' => 'inv_int1', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => 1],
            ['invoice_id' => 'inv_str', 'project_id' => 'prj_live_1', 'status' => 'paid', 'is_test' => 'false'],
        ] as $badData) {
            try {
                $sendNotif($liveGw, $badData);
                self::fail('Expected 400 WebhookException for missing/non-bool is_test');
            } catch (WebhookException $e) {
                self::assertSame(400, $e->getHttpStatus());
                self::assertSame('invalid_payload', $e->getProblemDetails()->getCode());
            }
        }

        // 4. Live gateway rejects project_id mismatch with 403 project_mismatch
        try {
            $sendNotif($liveGw, [
                'invoice_id' => 'inv_wrong_prj',
                'project_id' => 'prj_other',
                'status'     => 'paid',
                'is_test'    => false,
            ]);
            self::fail('Expected 403 WebhookException for project_id mismatch');
        } catch (WebhookException $e) {
            self::assertSame(403, $e->getHttpStatus());
            self::assertSame('project_mismatch', $e->getProblemDetails()->getCode());
        }

        // 5. Sandbox gateway rejects live invoice.paid (is_test: false) with 403 environment_mismatch
        [$sandboxGw] = $this->createGatewayWithMock([]);
        try {
            $sendNotif($sandboxGw, [
                'invoice_id' => 'inv_live_in_sb',
                'project_id' => 'prj_1',
                'status'     => 'paid',
                'is_test'    => false,
            ]);
            self::fail('Expected 403 WebhookException for live webhook in sandbox gateway');
        } catch (WebhookException $e) {
            self::assertSame(403, $e->getHttpStatus());
            self::assertSame('environment_mismatch', $e->getProblemDetails()->getCode());
        }

        // 6. Direct AcceptNotificationResponse fails closed on mismatched or missing is_test
        $liveReq = $liveGw->acceptNotification();
        $directMismatch = new \Omnipay\Paymos\Message\AcceptNotificationResponse($liveReq, [
            'event_id'   => 'evt_direct_1',
            'event_type' => 'invoice.paid',
            'data'       => ['invoice_id' => 'inv_sb', 'project_id' => 'prj_live_1', 'is_test' => true],
        ]);
        self::assertTrue($directMismatch->isTest());
        self::assertFalse($directMismatch->isSuccessful());
        self::assertSame(NotificationInterface::STATUS_FAILED, $directMismatch->getTransactionStatus());

        $directMissing = new \Omnipay\Paymos\Message\AcceptNotificationResponse($liveReq, [
            'event_id'   => 'evt_direct_2',
            'event_type' => 'invoice.paid',
            'data'       => ['invoice_id' => 'inv_missing', 'project_id' => 'prj_live_1'],
        ]);
        self::assertNull($directMissing->isTest());
        self::assertFalse($directMissing->isSuccessful());
        self::assertSame(NotificationInterface::STATUS_FAILED, $directMissing->getTransactionStatus());

        $directCancelledMismatch = new \Omnipay\Paymos\Message\AcceptNotificationResponse($liveReq, [
            'event_id'   => 'evt_direct_3',
            'event_type' => 'invoice.cancelled',
            'data'       => ['invoice_id' => 'inv_sb_cancel', 'project_id' => 'prj_live_1', 'is_test' => true],
        ]);
        self::assertFalse($directCancelledMismatch->isCancelled());
        self::assertSame(NotificationInterface::STATUS_FAILED, $directCancelledMismatch->getTransactionStatus());

        // 7. FetchTransactionResponse enforces strict boolean is_test === testMode and projectId across all status predicates
        $fetchLiveGw = $makeLiveGateway([
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'invoice_id' => 'inv_fetch_ok',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => false,
            ], JSON_THROW_ON_ERROR)),
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'invoice_id' => 'inv_fetch_sb',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => true,
            ], JSON_THROW_ON_ERROR)),
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'invoice_id' => 'inv_fetch_missing',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
            ], JSON_THROW_ON_ERROR)),
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'invoice_id' => 'inv_fetch_str',
                'project_id' => 'prj_live_1',
                'status'     => 'paid',
                'is_test'    => 'false',
            ], JSON_THROW_ON_ERROR)),
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'invoice_id' => 'inv_fetch_prj',
                'project_id' => 'prj_other',
                'status'     => 'paid',
                'is_test'    => false,
            ], JSON_THROW_ON_ERROR)),
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'invoice_id' => 'inv_fetch_sb_exp',
                'project_id' => 'prj_live_1',
                'status'     => 'expired',
                'is_test'    => true,
            ], JSON_THROW_ON_ERROR)),
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'invoice_id' => 'inv_fetch_sb_under',
                'project_id' => 'prj_live_1',
                'status'     => 'underpaid',
                'is_test'    => true,
            ], JSON_THROW_ON_ERROR)),
            new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'invoice_id' => 'inv_fetch_sb_open',
                'project_id' => 'prj_live_1',
                'status'     => 'confirming',
                'is_test'    => true,
            ], JSON_THROW_ON_ERROR)),
        ]);

        $rOk = $fetchLiveGw->fetchTransaction(['transactionReference' => 'inv_fetch_ok'])->send();
        self::assertTrue($rOk->isSuccessful());
        self::assertFalse($rOk->isTest());

        $rSb = $fetchLiveGw->fetchTransaction(['transactionReference' => 'inv_fetch_sb'])->send();
        self::assertFalse($rSb->isSuccessful());
        self::assertFalse($rSb->isTerminal());
        self::assertTrue($rSb->isTest());

        $rMissing = $fetchLiveGw->fetchTransaction(['transactionReference' => 'inv_fetch_missing'])->send();
        self::assertFalse($rMissing->isSuccessful());
        self::assertFalse($rMissing->isTerminal());
        self::assertNull($rMissing->isTest());

        $rStr = $fetchLiveGw->fetchTransaction(['transactionReference' => 'inv_fetch_str'])->send();
        self::assertFalse($rStr->isSuccessful());
        self::assertNull($rStr->isTest());

        $rWrongPrj = $fetchLiveGw->fetchTransaction(['transactionReference' => 'inv_fetch_prj'])->send();
        self::assertFalse($rWrongPrj->isSuccessful());

        $rSbExp = $fetchLiveGw->fetchTransaction(['transactionReference' => 'inv_fetch_sb_exp'])->send();
        self::assertFalse($rSbExp->isCancelled());
        self::assertFalse($rSbExp->isExpired());
        self::assertFalse($rSbExp->isTerminal());
        self::assertSame('expired', $rSbExp->getInvoiceStatus());

        $rSbUnder = $fetchLiveGw->fetchTransaction(['transactionReference' => 'inv_fetch_sb_under'])->send();
        self::assertFalse($rSbUnder->isUnderpaid());
        self::assertFalse($rSbUnder->isTerminal());

        $rSbOpen = $fetchLiveGw->fetchTransaction(['transactionReference' => 'inv_fetch_sb_open'])->send();
        self::assertSame('confirming', $rSbOpen->getInvoiceStatus());
        self::assertFalse($rSbOpen->isPending());

        // 8. A10-02: Strict boolean testMode rejects string 'false'/'true'/int 0/1 (no PHP truthy coercion)
        foreach (['false', 'true', '0', '1', 0, 1] as $badMode) {
            [$badModeGw] = $this->createGatewayWithMock([]);
            $badModeGw->initialize([
                'apiKey'        => 'pk_live_key',
                'apiSecret'     => 'sk_live_secret',
                'webhookSecret' => self::WEBHOOK_SECRET,
                'projectId'     => 'prj_live_1',
                'testMode'      => $badMode,
            ]);
            self::assertSame('(invalid)', $badModeGw->__debugInfo()['testMode']);
            try {
                $badModeGw->fetchTransaction(['transactionReference' => 'inv_1'])->send();
                self::fail('Expected InvalidRequestException for non-bool testMode on fetchTransaction');
            } catch (InvalidRequestException) {
                self::addToAssertionCount(1);
            }
            try {
                $sendNotif($badModeGw, ['invoice_id' => 'inv_1', 'project_id' => 'prj_live_1', 'is_test' => false]);
                self::fail('Expected InvalidRequestException for non-bool testMode on acceptNotification');
            } catch (InvalidRequestException) {
                self::addToAssertionCount(1);
            }
        }

        // 9. A10-02: apiKey / apiSecret prefix parity with testMode in AcceptNotificationRequest & AcceptNotificationResponse
        [$mismatchKeyGw] = $this->createGatewayWithMock([]);
        $mismatchKeyGw->initialize([
            'apiKey'        => 'pk_test_key',
            'apiSecret'     => 'sk_live_secret',
            'webhookSecret' => self::WEBHOOK_SECRET,
            'projectId'     => 'prj_live_1',
            'testMode'      => false,
        ]);
        try {
            $sendNotif($mismatchKeyGw, ['invoice_id' => 'inv_1', 'project_id' => 'prj_live_1', 'is_test' => false]);
            self::fail('Expected 403 environment_mismatch when apiKey prefix conflicts with testMode');
        } catch (WebhookException $e) {
            self::assertSame(403, $e->getHttpStatus());
            self::assertSame('environment_mismatch', $e->getProblemDetails()->getCode());
        }

        $directMismatchKeyResp = new \Omnipay\Paymos\Message\AcceptNotificationResponse(
            $mismatchKeyGw->acceptNotification(),
            [
                'event_id'   => 'evt_key_mismatch',
                'event_type' => 'invoice.paid',
                'data'       => ['invoice_id' => 'inv_1', 'project_id' => 'prj_live_1', 'is_test' => false],
            ]
        );
        self::assertFalse($directMismatchKeyResp->isSuccessful());
        self::assertSame(NotificationInterface::STATUS_FAILED, $directMismatchKeyResp->getTransactionStatus());
    }
}
