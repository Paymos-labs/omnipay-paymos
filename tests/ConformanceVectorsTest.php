<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Tests;

use Omnipay\Common\Exception\InvalidRequestException;
use Omnipay\Common\Http\ClientInterface;
use Omnipay\Paymos\Gateway;
use Omnipay\Paymos\Support\ProblemDetails;
use Omnipay\Paymos\Support\Signer;
use Omnipay\Paymos\Support\WebhookVerifier;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request as HttpRequest;

/**
 * Pins and verifies ALL 20/20 canonical Paymos SDK conformance vectors from
 * tests/fixtures/contract.json (SHA-256 verified), plus RFC 9457 ProblemDetails,
 * invoice product line-item wire formats, and refund contract constraints.
 */
final class ConformanceVectorsTest extends TestCase
{
    private const CONTRACT_SHA256 = 'd1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975';

    /** @var array<string, mixed> */
    private array $contract;

    protected function setUp(): void
    {
        $path = __DIR__ . '/fixtures/contract.json';
        self::assertFileExists($path);
        $raw = file_get_contents($path);
        self::assertIsString($raw);
        $normalized = str_replace("\r\n", "\n", $raw);
        self::assertSame(self::CONTRACT_SHA256, hash('sha256', $normalized));

        $decoded = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        $this->contract = $decoded;
    }

    public function testPostSigningVector(): void
    {
        $v = $this->contract['vectors']['post_signing'];
        $signed = Signer::signRequest(
            $v['api_key'],
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );

        self::assertSame($v['body_sha256'], $signed['body_hash']);
        self::assertSame('AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=', $signed['signature']);
        self::assertSame($v['signature'], $signed['signature']);
        self::assertSame($v['authorization'], $signed['authorization']);
        self::assertSame($v['authorization'], $signed['headers']['Authorization']);
        self::assertSame($v['timestamp'], $signed['headers']['X-Request-Timestamp']);
    }

    public function testPostEmptyBodySigningVector(): void
    {
        $v = $this->contract['vectors']['post_empty_body_signing'];
        $signed = Signer::signRequest(
            $v['api_key'],
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );

        // Body-less POST hashes to "" (never sha256(""))
        self::assertSame('', $signed['body_hash']);
        self::assertSame('3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=', $signed['signature']);
        self::assertSame($v['signature'], $signed['signature']);
        self::assertSame($v['authorization'], $signed['authorization']);
    }

    public function testGetQuerySigningVector(): void
    {
        $v = $this->contract['vectors']['get_query_signing'];

        // Verify both canonical query string input AND unsorted array input produce exact vector
        $signedFromStr = Signer::signRequest(
            $v['api_key'],
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );
        self::assertSame('O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=', $signedFromStr['signature']);
        self::assertSame($v['signature'], $signedFromStr['signature']);

        $signedFromMap = Signer::signRequest(
            $v['api_key'],
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            [
                'status'     => ['paid_over', 'paid'],
                'project_id' => 'prj/a',
                'limit'      => 50,
            ],
            null
        );
        self::assertSame($v['signature'], $signedFromMap['signature']);
    }

    public function testCanonicalWebhookVector(): void
    {
        $v = $this->contract['vectors']['webhook'];

        $computed = WebhookVerifier::signPayload($v['secret'], $v['timestamp'], $v['raw_body']);
        self::assertSame('8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b', $computed);
        self::assertSame($v['signature'], $computed);

        $detail = WebhookVerifier::verifyDetailed(
            $v['raw_body'],
            $v['header'],
            $v['secret'],
            null,
            $v['tolerance_seconds'],
            $v['now']
        );
        self::assertTrue($detail['valid']);
        self::assertSame(1, $detail['matched_index']);
        self::assertSame(0, $detail['matched_secret_index']);
        self::assertSame(2, $detail['signature_count']);
        self::assertSame(0, $detail['skew_seconds']);

        $event = WebhookVerifier::verifyAndDecode(
            $v['raw_body'],
            $v['header'],
            $v['secret'],
            null,
            $v['tolerance_seconds'],
            $v['now']
        );
        self::assertSame('evt_123', $event['event_id']);
        self::assertSame('invoice.paid', $event['event_type']);
        self::assertSame(1, $event['version']);
        self::assertSame('inv_123', $event['data']['invoice_id']);
    }

    public function testAllSixteenTonWebhookVectors(): void
    {
        $ton = $this->contract['vectors']['ton_webhooks'];
        $vectors = $ton['vectors'];
        self::assertCount(16, $vectors);

        foreach ($vectors as $vec) {
            $event = WebhookVerifier::verifyAndDecode(
                $vec['raw_body'],
                $vec['header'],
                $ton['secret'],
                null,
                300,
                $ton['now'],
                true
            );
            self::assertSame($vec['event_id'], $event['event_id'], "Failed vector {$vec['name']}");
            self::assertSame($vec['event_type'], $event['event_type'], "Failed vector {$vec['name']}");
            self::assertSame($vec['version'], $event['version'], "Failed vector {$vec['name']}");

            foreach ($vec['expect'] as $check) {
                $cursor = $event['data'];
                foreach ($check['path'] as $segment) {
                    self::assertIsArray($cursor, "Vector {$vec['name']} path segment {$segment}");
                    self::assertArrayHasKey($segment, $cursor, "Vector {$vec['name']} missing {$segment}");
                    $cursor = $cursor[$segment];
                }
                self::assertSame($check['value'], $cursor, "Vector {$vec['name']} mismatch");
            }

            // M-3: verify AcceptNotificationResponse refund & transactionReference semantics on contract vectors
            if ($vec['name'] === 'refund_friendly' || $vec['name'] === 'refund_raw') {
                $mockClient = $this->createMock(ClientInterface::class);
                $gw = new Gateway($mockClient, new HttpRequest());
                $gw->initialize(['webhookSecret' => $ton['secret']]);
                $notif = $gw->acceptNotification([
                    'httpMethod' => 'POST',
                    'headers'    => ['X-Webhook-Signature' => $vec['header']],
                    'rawBody'    => $vec['raw_body'],
                    'nowSeconds' => $ton['now'],
                ])->send();
                self::assertSame('wdr_2', $notif->getTransactionReference(), "Vector {$vec['name']} tx ref");
                self::assertSame('inv_1', $notif->getInvoiceId(), "Vector {$vec['name']} invoice_id");
                self::assertTrue($notif->isRefund(), "Vector {$vec['name']} isRefund");
            }
        }
    }

    public function testProblemDetailsFlatAndMultiVectors(): void
    {
        $flatRaw = json_encode($this->contract['vectors']['problem_details']['flat'], JSON_THROW_ON_ERROR);
        $flat = ProblemDetails::parseStrict($flatRaw, 409);
        self::assertNotNull($flat);
        self::assertSame('about:blank', $flat->getType());
        self::assertSame('Conflict', $flat->getTitle());
        self::assertSame(409, $flat->getStatus());
        self::assertSame('Conflict.', $flat->getDetail());
        self::assertSame('conflict', $flat->getCode());
        self::assertSame('client_request_id', $flat->getField());
        self::assertSame([], $flat->getFieldErrors());

        $multiRaw = json_encode($this->contract['vectors']['problem_details']['multi'], JSON_THROW_ON_ERROR);
        $multi = ProblemDetails::parseStrict($multiRaw, 400);
        self::assertNotNull($multi);
        self::assertSame('about:blank', $multi->getType());
        self::assertSame(400, $multi->getStatus());
        self::assertSame('validation_failed', $multi->getCode());
        self::assertNull($multi->getField());
        $fieldErrs = $multi->getFieldErrors();
        self::assertCount(1, $fieldErrs);
        [$firstErr] = $fieldErrs;
        self::assertSame('field_required', $firstErr['code']);
        self::assertSame('address', $firstErr['field']);
        self::assertSame('Required.', $firstErr['message']);
    }

    public function testInvoiceProductsAndRefundContractVectors(): void
    {
        $mockClient = $this->createMock(ClientInterface::class);
        $gateway = new Gateway($mockClient, new HttpRequest());
        $gateway->initialize([
            'apiKey'    => 'pk_test_key',
            'apiSecret' => 'sk_test_secret',
            'projectId' => 'prj_1',
            'testMode'  => true,
        ]);

        // Invoice single-product & multi-product vectors
        foreach (['create_single_product', 'create_multi_product', 'legacy_without_products'] as $caseKey) {
            $body = $this->contract['vectors']['invoices'][$caseKey]['body'];
            $opts = [
                'projectId'       => $body['project_id'],
                'amount'          => $body['amount'],
                'currency'        => $body['currency'],
                'externalOrderId' => $body['external_order_id'],
            ];
            if (isset($body['products'])) {
                $opts['products'] = $body['products'];
            }
            $data = $gateway->purchase($opts)->getData();
            self::assertSame($body, $data, "Mismatch for invoice vector {$caseKey}");
        }

        // Refund create & overpayment vectors + rejected_fields enforcement
        $refundVecs = $this->contract['vectors']['refunds'];
        foreach (['create', 'overpayment'] as $rKey) {
            $body = $refundVecs[$rKey]['body'];
            $data = $gateway->refund([
                'transactionReference' => $body['invoice_id'],
                'mode'                 => $body['mode'],
                'externalOrderId'      => $body['external_order_id'],
            ])->getData();
            self::assertSame($body, $data);
        }

        foreach ($refundVecs['create']['rejected_fields'] as $forbiddenField) {
            try {
                $gateway->refund([
                    'transactionReference' => 'inv_74BPZFhr9qy9Uz2fbRkdJX',
                    'mode'                 => 'full',
                    $forbiddenField        => ($forbiddenField === 'parts' ? [['a' => 1]] : '10.00'),
                ])->getData();
                self::fail("Expected InvalidRequestException for forbidden refund field {$forbiddenField}");
            } catch (InvalidRequestException) {
                self::addToAssertionCount(1);
            }
        }
    }
}
