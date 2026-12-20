<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Tests;

use Omnipay\Paymos\Exception\WebhookException;
use Omnipay\Paymos\Support\WebhookVerifier;
use PHPUnit\Framework\TestCase;

/**
 * Tests constant-time X-Webhook-Signature verification, zero-oracle secret failures,
 * strict HTTP framing (405/413/415/400/401), forbidden aliases, duplicate headers,
 * and strict RFC 8259 JSON / envelope validation.
 */
final class WebhookVerifierTest extends TestCase
{
    private const PRIMARY_SECRET = 'whsec_primary_unit_secret';
    private const PREVIOUS_SECRET = 'whsec_rotated_unit_secret';
    private const NOW = 1700000000;

    private function sampleBody(array $overrides = []): string
    {
        $payload = array_replace([
            'event_id'    => 'evt_unit_1',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => self::NOW,
            'data'        => [
                'invoice_id'  => 'inv_unit_1',
                'status'      => 'paid',
                'nullable_ok' => null,
            ],
        ], $overrides);

        return json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    public function testDualSecretRotationZeroToleranceAndPrimaryFailClosedOracle(): void
    {
        $body = $this->sampleBody();
        $sigPrimary = WebhookVerifier::buildSignatureHeader(self::PRIMARY_SECRET, self::NOW, $body);
        $sigPrev = WebhookVerifier::buildSignatureHeader(self::PREVIOUS_SECRET, self::NOW, $body);

        // Exact tolerance=0 allowed when now === t; 1s skew rejected
        $okZero = WebhookVerifier::verifyDetailed($body, $sigPrimary, self::PRIMARY_SECRET, null, 0, self::NOW);
        self::assertTrue($okZero['valid']);
        $skewZero = WebhookVerifier::verifyDetailed($body, $sigPrimary, self::PRIMARY_SECRET, null, 0, self::NOW + 1);
        self::assertFalse($skewZero['valid']);
        self::assertSame('timestamp_skew', $skewZero['reason']);

        // Rotated previous secret accepted when primary is ALSO valid
        $okPrev = WebhookVerifier::verifyDetailed($body, $sigPrev, self::PRIMARY_SECRET, self::PREVIOUS_SECRET, 300, self::NOW);
        self::assertTrue($okPrev['valid']);
        self::assertSame(1, $okPrev['matched_secret_index']);

        // Primary empty or invalid MUST fail closed even when previousWebhookSecret is valid -> uniform 401!
        foreach (['', null, 'not_a_whsec'] as $badPrimary) {
            $res = WebhookVerifier::verifyDetailed($body, $sigPrev, $badPrimary, self::PREVIOUS_SECRET, 300, self::NOW);
            self::assertFalse($res['valid']);
            self::assertSame('invalid_secret', $res['reason']);

            try {
                WebhookVerifier::verifyHttpRequest(
                    'POST',
                    ['X-Webhook-Signature' => $sigPrev],
                    $body,
                    $badPrimary,
                    self::PREVIOUS_SECRET,
                    300,
                    self::NOW
                );
                self::fail('Expected 401 WebhookException');
            } catch (WebhookException $e) {
                self::assertSame(401, $e->getHttpStatus());
                self::assertSame('invalid_signature', $e->getProblemDetails()->getCode());
                self::assertSame(WebhookVerifier::WWW_AUTHENTICATE, $e->getProblemDetails()->getHeaders()['WWW-Authenticate']);
            }
        }
    }

    public function testMethodOverride405BodyCap413BeforeContentEncoding415AndFraming400(): void
    {
        $body = $this->sampleBody();
        $sig = WebhookVerifier::buildSignatureHeader(self::PRIMARY_SECRET, self::NOW, $body);

        // 405 + Allow: POST for non-POST and all method overrides
        foreach (['GET', 'PUT', 'DELETE', 'PATCH'] as $method) {
            try {
                WebhookVerifier::verifyHttpRequest($method, ['X-Webhook-Signature' => $sig], $body, self::PRIMARY_SECRET, null, 300, self::NOW);
                self::fail("Expected 405 for {$method}");
            } catch (WebhookException $e) {
                self::assertSame(405, $e->getHttpStatus());
                self::assertSame('POST', $e->getProblemDetails()->getHeaders()['Allow']);
            }
        }
        foreach (['X-HTTP-Method-Override', 'X-Method-Override', 'X-HTTP-Method'] as $overrideHdr) {
            try {
                WebhookVerifier::verifyHttpRequest(
                    'POST',
                    ['X-Webhook-Signature' => $sig, $overrideHdr => 'PUT'],
                    $body,
                    self::PRIMARY_SECRET,
                    null,
                    300,
                    self::NOW
                );
                self::fail("Expected 405 for {$overrideHdr}");
            } catch (WebhookException $e) {
                self::assertSame(405, $e->getHttpStatus());
                self::assertSame('POST', $e->getProblemDetails()->getHeaders()['Allow']);
            }
        }
        try {
            WebhookVerifier::verifyHttpRequest(
                'POST',
                ['X-Webhook-Signature' => $sig],
                $body,
                self::PRIMARY_SECRET,
                null,
                300,
                self::NOW,
                ['_method' => 'DELETE']
            );
            self::fail('Expected 405 for _method query param');
        } catch (WebhookException $e) {
            self::assertSame(405, $e->getHttpStatus());
            self::assertSame('POST', $e->getProblemDetails()->getHeaders()['Allow']);
        }

        // 413 (1 MiB cap) MUST fire BEFORE 415 Content-Encoding
        $oversized = str_repeat('a', WebhookVerifier::MAX_BODY_BYTES + 1);
        try {
            WebhookVerifier::verifyHttpRequest(
                'POST',
                ['X-Webhook-Signature' => $sig, 'Content-Encoding' => 'gzip'],
                $oversized,
                self::PRIMARY_SECRET,
                null,
                300,
                self::NOW
            );
            self::fail('Expected 413 before 415');
        } catch (WebhookException $e) {
            self::assertSame(413, $e->getHttpStatus());
            self::assertSame('payload_too_large', $e->getProblemDetails()->getCode());
        }

        // 415 for empty/comma/duplicate/NBSP/non-identity Content-Encoding; single "identity" passes
        foreach (['', ' ', 'gzip', 'deflate', 'br', 'identity, gzip', 'identity,', "identity\xC2\xA0", ['identity', 'identity']] as $badCe) {
            try {
                WebhookVerifier::verifyHttpRequest(
                    'POST',
                    ['X-Webhook-Signature' => $sig, 'Content-Encoding' => $badCe],
                    $body,
                    self::PRIMARY_SECRET,
                    null,
                    300,
                    self::NOW
                );
                self::fail('Expected 415 for invalid Content-Encoding');
            } catch (WebhookException $e) {
                self::assertSame(415, $e->getHttpStatus());
            }
        }
        $okIdentity = WebhookVerifier::verifyHttpRequest(
            'POST',
            ['X-Webhook-Signature' => $sig, 'Content-Encoding' => ' identity '],
            $body,
            self::PRIMARY_SECRET,
            null,
            300,
            self::NOW
        );
        self::assertSame('evt_unit_1', $okIdentity['event']['event_id']);
        self::assertArrayHasKey('nullable_ok', $okIdentity['event']['data']);
        self::assertNull($okIdentity['event']['data']['nullable_ok']);

        // 400 for CL+TE, bad TE, bad CL
        foreach ([
            ['Content-Length' => (string) strlen($body), 'Transfer-Encoding' => 'chunked'],
            ['Transfer-Encoding' => 'gzip, chunked'],
            ['Transfer-Encoding' => 'chunked,'],
            ['Content-Length' => '0123'],
            ['Content-Length' => '10, 10'],
            ['Content-Length' => ['10', '10']],
        ] as $badFrame) {
            $hdrs = array_merge(['X-Webhook-Signature' => $sig], $badFrame);
            try {
                WebhookVerifier::verifyHttpRequest('POST', $hdrs, $body, self::PRIMARY_SECRET, null, 300, self::NOW);
                self::fail('Expected 400 for bad HTTP framing');
            } catch (WebhookException $e) {
                self::assertSame(400, $e->getHttpStatus());
            }
        }

        // Forbidden signature aliases (including all 6 named aliases) & duplicates -> 400
        $vendor = 'Paymos';
        foreach ([
            'X-' . $vendor . '-Signature',
            'Webhook-Signature',
            'X-Webhook-Signatures',
            'Webhook-Signatures',
            $vendor . '-Webhook-Signature',
            $vendor . '-Signature',
        ] as $alias) {
            try {
                WebhookVerifier::verifyHttpRequest(
                    'POST',
                    ['X-Webhook-Signature' => $sig, $alias => $sig],
                    $body,
                    self::PRIMARY_SECRET,
                    null,
                    300,
                    self::NOW
                );
                self::fail("Expected 400 for forbidden alias {$alias}");
            } catch (WebhookException $e) {
                self::assertSame(400, $e->getHttpStatus());
                self::assertSame('unsupported_signature_header', $e->getProblemDetails()->getCode());
            }
        }

        // Duplicate X-Webhook-Signature & comma-joined duplicate -> 400
        foreach ([
            ['X-Webhook-Signature' => [$sig, $sig]],
            ['X-Webhook-Signature' => $sig . ', ' . $sig],
        ] as $dupHdr) {
            try {
                WebhookVerifier::verifyHttpRequest('POST', $dupHdr, $body, self::PRIMARY_SECRET, null, 300, self::NOW);
                self::fail('Expected 400 for duplicate signature header');
            } catch (WebhookException $e) {
                self::assertSame(400, $e->getHttpStatus());
                self::assertSame('duplicate_signature_header', $e->getProblemDetails()->getCode());
            }
        }
    }

    public function testStrictRfc8259JsonAndEnvelopeValidation(): void
    {
        $badPayloads = [
            // Duplicate key plain & via \uXXXX escape
            '{"event_id":"e1","event_id":"e2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
            '{"event_id":"e1","\u0065vent_id":"e2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
            // Depth > 32
            '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":' . str_repeat('[', 35) . '1' . str_repeat(']', 35) . '}}',
            // Numeric token > 64 chars & huge exponent
            '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"n":' . str_repeat('9', 65) . '}}',
            '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"n":1e99999}}',
            // Raw lone surrogate
            '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"s":"\uD800"}}',
            // Non-trimmed / U+2028 / U+2029 / >256-char event_id & event_type
            '{"event_id":" e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
            "{\"event_id\":\"e1\xE2\x80\xA8x\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}",
            "{\"event_id\":\"e1\",\"event_type\":\"invoice.paid\xE2\x80\xA9\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}",
            '{"event_id":"' . str_repeat('a', 257) . '","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
            // Invalid occurred_at & non-object data
            '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":0,"data":{}}',
            '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":[]}',
        ];

        foreach ($badPayloads as $idx => $rawBody) {
            $sig = WebhookVerifier::buildSignatureHeader(self::PRIMARY_SECRET, self::NOW, $rawBody);
            try {
                WebhookVerifier::verifyAndDecode($rawBody, $sig, self::PRIMARY_SECRET, null, 300, self::NOW);
                self::fail("Expected 400 WebhookException for bad payload #{$idx}");
            } catch (WebhookException $e) {
                self::assertSame(400, $e->getHttpStatus(), "Expected 400 for bad payload #{$idx}");
            }
        }
    }

    public function testContentLengthMismatchRejectedWith400(): void
    {
        $body = $this->sampleBody();
        self::assertGreaterThan(50, strlen($body));
        $sig = WebhookVerifier::buildSignatureHeader(self::PRIMARY_SECRET, self::NOW, $body);

        // Exact Content-Length succeeds
        $ok = WebhookVerifier::verifyHttpRequest(
            'POST',
            ['X-Webhook-Signature' => $sig, 'Content-Length' => (string) strlen($body)],
            $body,
            self::PRIMARY_SECRET,
            null,
            300,
            self::NOW
        );
        self::assertSame('evt_unit_1', $ok['event']['event_id']);

        // Mismatched Content-Length (5 vs actual body length) MUST fail with 400 invalid_content_length
        try {
            WebhookVerifier::verifyHttpRequest(
                'POST',
                ['X-Webhook-Signature' => $sig, 'Content-Length' => '5'],
                $body,
                self::PRIMARY_SECRET,
                null,
                300,
                self::NOW
            );
            self::fail('Expected 400 WebhookException for Content-Length mismatch');
        } catch (WebhookException $e) {
            self::assertSame(400, $e->getHttpStatus());
            self::assertSame('invalid_content_length', $e->getProblemDetails()->getCode());
            self::assertSame('content_length_mismatch', $e->getReason());
        }
    }

    public function testRawQueryStringSemicolonAndEncodedMethodOverridesRejectedWith405(): void
    {
        $body = $this->sampleBody();
        $sig = WebhookVerifier::buildSignatureHeader(self::PRIMARY_SECRET, self::NOW, $body);

        // H-4 raw QUERY_STRING PoCs: semicolon separator, percent-encoded, double-encoded, >6-pass encoded
        $badRawQueries = [
            'foo=1;_method=DELETE',
            '%5fmethod=DELETE',
            '%255fmethod=DELETE',
            '%2525252525255fmethod=DELETE',
            'a=1&%20_METHOD%20=PUT',
        ];
        foreach ($badRawQueries as $qs) {
            try {
                WebhookVerifier::verifyHttpRequest(
                    'POST',
                    ['X-Webhook-Signature' => $sig],
                    $body,
                    self::PRIMARY_SECRET,
                    null,
                    300,
                    self::NOW,
                    [],
                    false,
                    WebhookVerifier::MAX_BODY_BYTES,
                    $qs
                );
                self::fail("Expected 405 for rawQueryString={$qs}");
            } catch (WebhookException $e) {
                self::assertSame(405, $e->getHttpStatus());
                self::assertSame('POST', $e->getProblemDetails()->getHeaders()['Allow']);
            }
        }

        // Also reject via parsed queryParams (case-insensitive, percent-encoded, semicolon sub-pair, nested arrays)
        $parsedNestedSemicolon = [];
        parse_str('a[]=1;_method=DELETE', $parsedNestedSemicolon);

        $deepNested = ['k' => 'ok'];
        for ($d = 0; $d < 9; $d++) {
            $deepNested = ['nested' => $deepNested];
        }

        $badParamBags = [
            ['_METHOD' => 'DELETE'],
            ['%5fmethod' => 'DELETE'],
            ['%255fmethod' => 'DELETE'],
            ['foo' => '1;_method=DELETE'],
            $parsedNestedSemicolon,
            ['a' => ['b' => ['%5fmethod' => 'DELETE']]],
            ['a' => ['b' => ['1;_method=DELETE']]],
            $deepNested,
        ];
        foreach ($badParamBags as $bag) {
            try {
                WebhookVerifier::verifyHttpRequest(
                    'POST',
                    ['X-Webhook-Signature' => $sig],
                    $body,
                    self::PRIMARY_SECRET,
                    null,
                    300,
                    self::NOW,
                    $bag
                );
                self::fail('Expected 405 for method override query param bag');
            } catch (WebhookException $e) {
                self::assertSame(405, $e->getHttpStatus());
                self::assertSame('POST', $e->getProblemDetails()->getHeaders()['Allow']);
            }
        }
    }

    public function testWebhookEnvelopeRejectsUnicodeFormatCharsAndNonAsciiOuterWhitespace(): void
    {
        // M-1: all 5 Unicode PoCs (\u200b, \u202e, \ufeff, \u00a0, \u3000) on event_id & event_type
        $badValues = [
            "evt\u{200B}1",
            "evt\u{202E}1",
            "\u{FEFF}evt1",
            "\u{00A0}evt1",
            "evt1\u{3000}",
        ];

        foreach ($badValues as $badVal) {
            foreach (['event_id', 'event_type'] as $field) {
                $overrides = $field === 'event_id'
                    ? ['event_id' => $badVal]
                    : ['event_type' => $badVal];
                $rawBody = $this->sampleBody($overrides);
                $sig = WebhookVerifier::buildSignatureHeader(self::PRIMARY_SECRET, self::NOW, $rawBody);

                try {
                    WebhookVerifier::verifyAndDecode($rawBody, $sig, self::PRIMARY_SECRET, null, 300, self::NOW);
                    self::fail("Expected 400 for M-1 bad {$field}");
                } catch (WebhookException $e) {
                    self::assertSame(400, $e->getHttpStatus());
                }
            }
        }
    }
}
