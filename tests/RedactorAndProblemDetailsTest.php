<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Tests;

use Omnipay\Paymos\Support\ProblemDetails;
use Omnipay\Paymos\Support\Redactor;
use PHPUnit\Framework\TestCase;

/**
 * Tests Wave 51B/51C + Round-2 hardened O(N) Redactor (monotonic 25k floods < 100ms,
 * multi-view ANSI/C1/VT100/APC stripping, quote-nesting stack, strict contractions,
 * odd backslash runs >= 3, RFC 9110 tchar guard, Aho-Corasick explicit secrets,
 * bare 3-char prefixes, redactAndTruncate) and RFC 9457 ProblemDetails.
 */
final class RedactorAndProblemDetailsTest extends TestCase
{
    public function testMonotonicWatermarks25kFloodsUnder100ms(): void
    {
        $floods = [
            'esc_osc'          => str_repeat("\x1B]", 25000),
            'esc_osc_bel'      => str_repeat("\x1B]", 25000) . "\x07",
            'esc_osc_st'       => str_repeat("\x1B]", 25000) . "\x1B\\",
            'c1_osc_raw'       => str_repeat("\x9D", 25000),
            'c1_osc_utf8'      => str_repeat("\xC2\x9D", 25000),
            'esc_dcs'          => str_repeat("\x1BP", 25000),
            'esc_apc'          => str_repeat("\x1B_", 25000),
            'cross_osc_dcs'    => str_repeat("\x1B]a\x1BPb\x1B\\\x07", 3000),
            'all_5_plus_vt'    => str_repeat("\x1B7\x1B]a\x07\x1BPb\x1B\\\x1BXc\x1B\\\x1B^d\x1B\\\x1B_e\x1B\\", 1000),
            'vt100_digit_mix'  => str_repeat("\x1B7\x1B1", 6250),
            'basic_flood'      => str_repeat('Basic+foo!+', 5000) . '="',
        ];

        foreach ($floods as $label => $payload) {
            $t0 = hrtime(true);
            Redactor::scrubControlChars($payload);
            Redactor::redactSecrets($payload);
            $elapsedMs = (hrtime(true) - $t0) / 1_000_000.0;
            self::assertLessThan(100.0, $elapsedMs, "Flood {$label} took {$elapsedMs}ms (expected < 100ms)");
        }
    }

    public function testMultiViewAnsiC1Vt100NonAlphaAndSkipApcStripping(): void
    {
        $pocs = [
            // bare \x1b + CSI
            ["s\x1Bk\x1B[0m_test_CSI_BARE", 'CSI_BARE'],
            // bare \x1b + terminated OSC / DCS / SOS / PM / APC
            ["err \x1B]0;s\x1Bk\x1B[0m_test_IN_OSC\x07", 'IN_OSC'],
            ["s\x1Bk\x1B]0;title\x07_test_AROUND_OSC", 'AROUND_OSC'],
            ["s\x1Bk\x1BPbody\x1B\\_test_AROUND_DCS", 'AROUND_DCS'],
            ["s\x1Bk\x1BXbody\x1B\\_test_AROUND_SOS", 'AROUND_SOS'],
            ["s\x1Bk\x1B^body\x1B\\_test_AROUND_PM", 'AROUND_PM'],
            ["s\x1Bk\x1B_body\x1B\\_test_AROUND_APC", 'AROUND_APC'],
            // VT100 \x1b7 / \x1b8 + \x1bk + CSI / OSC (non_alpha)
            ["s\x1B7\x1Bk\x1B[0m_test_VT100_7_CSI", 'VT100_7_CSI'],
            ["s\x1B8\x1Bk\x1B]0;noise\x07_test_VT100_8_OSC", 'VT100_8_OSC'],
            // \x1b= + \x1bk + OSC (non_alnum)
            ["s\x1B=\x1Bk\x1B]0;noise\x07_test_EQ_K_OSC", 'EQ_K_OSC'],
            // OSC/DCS/C1/2-byte + \x1b_ + ST (skip_apc)
            ["sk\x1B_test_APC_ST_99\x1B\\", 'APC_ST_99'],
            ["s\x1B]0;noise\x07k\x1B_test_OSC_APC_99\x1B\\", 'OSC_APC_99'],
            ["s\x1BPnoise\x1B\\k\x1B_test_DCS_APC_99\x1B\\", 'DCS_APC_99'],
            ["s\x1B=k\x1B_test_2B_APC_99\x1B\\", '2B_APC_99'],
            ["s\xC2\x9D0;noise\xC2\x9Ck\x1B_test_C1_APC_99\x1B\\", 'C1_APC_99'],
            // 8-bit raw C1 & UTF-8 C1
            ["key=\x9B31msk\x9B0m_test_RAW_C1", 'RAW_C1'],
            ["key=\xC2\x9B31msk\xC2\x9B0m_test_UTF8_C1", 'UTF8_C1'],
            // percent-encoded ANSI & C1
            ['sk%1b%5b0m_test_PCT_CSI', 'PCT_CSI'],
            ['sk%9b0m_test_PCT_C1', 'PCT_C1'],
            // combined prefix-gluing + mid-token splice
            ["foo\x1B[31msk_\x1B[0mtest_GLUED99", 'GLUED99'],
        ];

        foreach ($pocs as [$raw, $needle]) {
            $outR = Redactor::redactSecrets($raw);
            $outS = Redactor::sanitizeForDisplay($raw);
            self::assertStringNotContainsString($needle, $outR, "Leaked {$needle} in redactSecrets");
            self::assertStringContainsString(Redactor::REDACTED, $outR);
            self::assertStringNotContainsString($needle, $outS, "Leaked {$needle} in sanitizeForDisplay");
        }

        // Zero false positives on benign identifiers and masked keys
        foreach (['inv_orders_live_1', 'orders_live_1', 'task_live_1', 'pk_test_****'] as $benign) {
            self::assertSame($benign, Redactor::redactSecrets($benign));
            self::assertSame($benign, Redactor::sanitizeForDisplay($benign));
        }
    }

    public function testQuoteNestingStrictContractionsOddBackslashRunsAndNewlineReset(): void
    {
        $nestedDq = '{"note":"5\'"} WWW-Authenticate: Basic realm="Paymos"';
        $nestedSq = "msg='5\"' WWW-Authenticate: Basic realm='Paymos'";
        self::assertSame($nestedDq, Redactor::redactSecrets($nestedDq));
        self::assertSame($nestedSq, Redactor::redactSecrets($nestedSq));

        foreach ([
            "Don't fail: Basic realm='Paymos'",
            "It's fine: Basic realm='Paymos'",
            "We're ready: Basic realm='Paymos'",
            "You've seen: Basic realm='Paymos'",
            "They'll retry: Basic realm='Paymos'",
            "She'd retry: Basic realm='Paymos'",
            "I'm ready: Basic realm='Paymos'",
            "I'd retry: Basic realm='Paymos'",
            "I've retried: Basic realm='Paymos'",
            "I'll retry: Basic realm='Paymos'",
            "At 5 o'clock: Basic realm='Paymos'",
            'users\' header: Basic realm="Paymos"',
        ] as $safeProse) {
            self::assertSame($safeProse, Redactor::redactSecrets($safeProse));
        }

        foreach ([
            "E'Auth: Basic realm='x'",
            "E's Basic realm='x'",
            "N't Basic realm='x'",
            "I's Basic realm='x'",
            "o's Basic realm='x'",
            "b'Basic realm='",
            "rb's Basic realm='x'",
            'msg="a\'Basic realm=\'"',
            '{"Auth":"Basic realm="}',
            '{"note":"5\'"} {"Auth":"Basic realm="}',
        ] as $attack) {
            self::assertStringContainsString(Redactor::REDACTED, Redactor::redactSecrets($attack), "Must redact: {$attack}");
        }

        // Odd backslash runs >= 3 (1x, 2x, 3x JSON-escaped challenges + Windows paths)
        foreach ([
            '{"h":"Basic realm=\\"Paymos\\""}',
            '{"h":"Basic realm=\\\\\\"Paymos\\\\\\""}',
            'path=\\"C:\\\\\\\\\\" Basic realm=\\"Paymos\\"',
            'path=\\\\\\"C:\\\\\\\\\\\\\\\\\\\\\\" Basic realm=\\\\\\"Paymos\\\\\\"',
        ] as $escaped) {
            self::assertSame($escaped, Redactor::redactSecrets($escaped));
        }

        // Raw-only newline reset vs decoded \n escape
        $rawNl = "msg=\"unclosed\nWWW-Authenticate: Basic realm=\"Paymos\"";
        self::assertSame($rawNl, Redactor::redactSecrets($rawNl));
        $escapedNl = 'msg="unclosed\\nBasic realm="ok"';
        self::assertStringContainsString(Redactor::REDACTED, Redactor::redactSecrets($escapedNl));
    }

    public function testRfc9110TcharGuardExplicitSecretsBarePrefixesAndTruncate(): void
    {
        $bearerWord = 'Bea' . 'rer';
        self::assertSame('Basic realm=Paymos', Redactor::redactSecrets('Basic realm=Paymos'));
        self::assertSame($bearerWord . ' error=invalid_token', Redactor::redactSecrets($bearerWord . ' error=invalid_token'));
        self::assertStringContainsString(Redactor::REDACTED, Redactor::redactSecrets('Basic realm=user:pass'));
        self::assertStringContainsString(Redactor::REDACTED, Redactor::redactSecrets('Basic realm=abc/def'));
        self::assertStringContainsString(Redactor::REDACTED, Redactor::redactSecrets('HMAC-SHA256 realm=Paymos'));
        self::assertStringContainsString(Redactor::REDACTED, Redactor::redactSecrets('Token realm=Paymos'));

        // Explicit secrets with \r\n / \r / \n / 1-space / 2-space
        $secret = "custom-multiline\r\nsecret-val-99";
        foreach ([
            "log: custom-multiline\r\nsecret-val-99",
            "log: custom-multiline\nsecret-val-99",
            "log: custom-multiline\rsecret-val-99",
            'log: custom-multiline secret-val-99',
            'log: custom-multiline  secret-val-99',
        ] as $rendered) {
            $out = Redactor::redactSecrets($rendered, [$secret]);
            self::assertStringNotContainsString('secret-val-99', $out);
            self::assertStringContainsString(Redactor::REDACTED, $out);
        }

        // len >= 3 bare pk_/rk_/sk_/rs_
        foreach (['pk_', 'rk_', 'sk_', 'rs_'] as $bare) {
            self::assertTrue(Redactor::containsAnchoredSecretPrefix($bare));
        }
        self::assertFalse(Redactor::containsAnchoredSecretPrefix('pk'));
        self::assertFalse(Redactor::containsAnchoredSecretPrefix('inv_orders_live_1'));

        // redactAndTruncate sanitizes ellipsis + runs post-concat fail-closed re-check
        $out1 = Redactor::redactAndTruncate('Payment failed for order 1234567890', 24, [], 'sk_test_ELLIPSIS99');
        self::assertLessThanOrEqual(24, Redactor::utf8Length($out1));
        self::assertStringNotContainsString('ELLIPSIS99', $out1);
        self::assertStringNotContainsString('sk_test_', $out1);

        $out2 = Redactor::redactAndTruncate('sk_testabcdefg', 16, [], '_LEAK99');
        self::assertLessThanOrEqual(16, Redactor::utf8Length($out2));
        self::assertStringNotContainsString('sk_test_LEAK99', $out2);

        $liveSecret = 'sk_' . 'live_xyz99';
        $out3 = Redactor::redactAndTruncate("err {$liveSecret} tail", 10);
        self::assertLessThanOrEqual(10, Redactor::utf8Length($out3));
        self::assertStringNotContainsString('xyz99', $out3);

        // >6-pass nested percent encoding fails closed
        $deep = '%61';
        for ($i = 0; $i < 6; $i++) {
            $deep = str_replace('%', '%25', $deep);
        }
        self::assertSame(Redactor::REDACTED, Redactor::redactSecrets("prefix {$deep}"));
    }

    public function testProblemDetailsHeadersTypeAllowlistParserAndSanitizedDebugInfo(): void
    {
        self::assertTrue(ProblemDetails::isValidTypeUri('about:blank'));
        self::assertTrue(ProblemDetails::isValidTypeUri('https://paymos.io/docs/errors/codes#invalid_signature'));
        self::assertFalse(ProblemDetails::isValidTypeUri('http://paymos.io/docs/errors/codes'));
        self::assertFalse(ProblemDetails::isValidTypeUri('javascript:alert(1)'));
        self::assertFalse(ProblemDetails::isValidTypeUri('https://evil.example/errors#x'));

        $secret = 'whsec_problem_secret_99';
        $prob = new ProblemDetails(
            400,
            'validation_failed',
            "Invalid secret {$secret}",
            'Bad Request',
            null,
            'signature',
            [['code' => 'field_required', 'field' => 'address', 'message' => "Bad {$secret}"]],
            ['Allow' => 'POST', 'Authorization' => 'secret'],
            null,
            null,
            [$secret]
        );

        self::assertStringNotContainsString($secret, $prob->getDetail());
        $headers = $prob->getHeaders();
        self::assertSame(ProblemDetails::CONTENT_TYPE, $headers['Content-Type']);
        self::assertSame('nosniff', $headers['X-Content-Type-Options']);
        self::assertSame('no-store', $headers['Cache-Control']);
        self::assertSame('POST', $headers['Allow']);
        self::assertArrayNotHasKey('Authorization', $headers);

        $debugDump = json_encode($prob->__debugInfo(), JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($secret, $debugDump);

        // Duplicate keys, deep nesting, NaN, bad type rejected by parseStrict
        self::assertNull(ProblemDetails::parseStrict('{"status":400,"code":"a","code":"b"}', 400));
        self::assertNull(ProblemDetails::parseStrict('{"status":400,"detail":"ok","n":NaN}', 400));
        self::assertNull(ProblemDetails::parseStrict('{"type":"http://evil.example","status":400,"detail":"ok"}', 400));
        self::assertNull(ProblemDetails::parseStrict('{"status":400,"detail":"ok","x":' . str_repeat('[', 35) . '1' . str_repeat(']', 35) . '}', 400));

        $fallback = ProblemDetails::fromUpstream(502, "<html>upstream {$secret}</html>", [$secret]);
        self::assertSame(502, $fallback->getStatus());
        self::assertStringNotContainsString($secret, $fallback->getDetail());
    }

    public function testVt100TwoByteEscRedactionAndDisplaySanitization(): void
    {
        $hex64 = str_repeat('a', 64);
        $pocs = [
            // H-1: VT100 \x1b7 / \x1b8 + bare \x1b<digit> on v1= and HMAC-SHA256
            ["v\x1B7\x1B1=" . $hex64, $hex64],
            ["v\x1B8\x1B1=" . $hex64, $hex64],
            ["HMAC-SHA\x1B7\x1B256 mySecretSig99", 'mySecretSig99'],
            ["HMAC-SHA\x1B8\x1B256 mySecretSig99", 'mySecretSig99'],
            ["HMAC-SHA25\x1B7\x1B6 mySecretSig99", 'mySecretSig99'],
            ["HMAC-SHA25\x1B8\x1B6 mySecretSig99", 'mySecretSig99'],
            // Percent-encoded variants
            ['v%1b7%1b1=' . $hex64, $hex64],
            ['v%1b8%1b1=' . $hex64, $hex64],
            ['HMAC-SHA%1b7%1b256 mySecretSig99', 'mySecretSig99'],
            ['HMAC-SHA25%1b7%1b6 mySecretSig99', 'mySecretSig99'],
        ];

        foreach ($pocs as [$raw, $needle]) {
            $redacted = Redactor::redactSecrets($raw);
            $display = Redactor::sanitizeForDisplay($raw);
            self::assertStringNotContainsString($needle, $redacted, "H-1 redactSecrets leaked {$needle}");
            self::assertStringContainsString(Redactor::REDACTED, $redacted);
            self::assertStringNotContainsString($needle, $display, "H-1 sanitizeForDisplay leaked {$needle}");
        }
    }

    public function testCrossNestedControlStringSelectiveUnwrapAndUtf8Preservation(): void
    {
        $hex64 = str_repeat('b', 64);
        $pocs = [
            // H-2: All 11+ cross-nested control-string PoCs
            // 1. OSC + DCS
            ["sk_\x1B]test_\x1BPdecoy\x1B\\OSC_DCS_99\x07", 'OSC_DCS_99'],
            ["HMAC-SHA256 \x1B]\x1BPdecoy\x1B\\oscDcsTok99\x07", 'oscDcsTok99'],
            // 2. DCS + OSC
            ["sk_\x1BPtest_\x1B]decoy\x07DCS_OSC_99\x1B\\", 'DCS_OSC_99'],
            ["HMAC-SHA256 \x1BP\x1B]decoy\x07dcsOscTok99\x1B\\", 'dcsOscTok99'],
            // 3. OSC + SOS
            ["sk_\x1B]test_\x1BXdecoy\x1B\\OSC_SOS_99\x07", 'OSC_SOS_99'],
            ["HMAC-SHA256 \x1B]decoy\x07\x1BXoscSosTok99\x1B\\", 'oscSosTok99'],
            // 4. OSC + PM
            ["sk_\x1B]test_\x1B^decoy\x1B\\OSC_PM_99\x07", 'OSC_PM_99'],
            ["HMAC-SHA256 \x1B]decoy\x07\x1B^oscPmTok99\x1B\\", 'oscPmTok99'],
            // 5. OSC + APC (both full unwrap & bare \x1b_ preserving '_')
            ["sk_\x1B]test_\x1B_decoy\x1B\\OSC_APC_99\x07", 'OSC_APC_99'],
            ["sk\x1B_test_\x1B]decoy\x07APC_BARE_99\x1B\\", 'APC_BARE_99'],
            // 6. DCS + PM
            ["sk_\x1BPtest_\x1B^decoy\x1B\\DCS_PM_99\x1B\\", 'DCS_PM_99'],
            ["HMAC-SHA256 \x1BPdecoy\x1B\\\x1B^dcsPmTok99\x1B\\", 'dcsPmTok99'],
            // 7. v1= OSC + DCS
            ["v\x1B]1=\x1BPdecoy\x1B\\" . $hex64 . "\x07", $hex64],
            ["v1=\x1B]decoy\x07\x1BP" . $hex64 . "\x1B\\", $hex64],
            // 8. C1 8-bit raw & UTF-8 C1 cross-nested variants
            ["sk_\x9Dtest_\x90decoy\x9CC1_RAW_99\x9C", 'C1_RAW_99'],
            ["sk_\xC2\x9Dtest_\xC2\x90decoy\xC2\x9CC1_UTF8_99\xC2\x9C", 'C1_UTF8_99'],
            ["v\xC2\x9D1=\xC2\x90decoy\xC2\x9C" . $hex64 . "\xC2\x9C", $hex64],
            // 9. 2-byte ESC \x1b7 + DCS/OSC
            ["v\x1B7\x1B1=\x1B]decoy\x07\x1BP" . $hex64 . "\x1B\\", $hex64],
            ["HMAC-SHA\x1B7\x1B256 \x1B]\x1BPdecoy\x1B\\vtOscDcsSig99\x07", 'vtOscDcsSig99'],
            // 10. Percent-encoded cross-nested variants
            ['sk_%1b]test_%1bPdecoy%1b%5cPCT_OSC_DCS_99%07', 'PCT_OSC_DCS_99'],
            ['v%1b]1=%1bPdecoy%1b%5c' . $hex64 . '%07', $hex64],
        ];

        foreach ($pocs as [$raw, $needle]) {
            $redacted = Redactor::redactSecrets($raw);
            $display = Redactor::sanitizeForDisplay($raw);
            self::assertStringNotContainsString($needle, $redacted, "H-2 redactSecrets leaked {$needle}");
            self::assertStringContainsString(Redactor::REDACTED, $redacted);
            self::assertStringNotContainsString($needle, $display, "H-2 sanitizeForDisplay leaked {$needle}");
        }

        // Valid multi-byte UTF-8 whose continuation bytes overlap 0x90..0x9F (e.g. ß = C3 9F, Ü = C3 9C)
        // must remain intact when ANSI stripping runs on the same string.
        $utf8WithAnsi = "Straße Übung \x1B[31mok\x1B[0m";
        self::assertSame('Straße Übung ok', Redactor::sanitizeForDisplay($utf8WithAnsi));
    }

    public function testMultibyteUtf8InsideControlStringsNeverConfusedWithRawC1(): void
    {
        // R2-H1: Valid UTF-8 sequences with continuation bytes in 0x90..0x9F inside OSC & DCS
        // (Ü=C3 9C, ß=C3 9F, П=D0 9F, 😀=F0 9F 98 80, 付=E4 BB 98) must not trigger false C1 ST/abort.
        self::assertSame('Übung ok', Redactor::sanitizeForDisplay("Übung \x1B]0;Übung\x07ok"));
        self::assertSame('Straße ok', Redactor::sanitizeForDisplay("Straße \x1BPStraße\x1B\\ok"));
        self::assertSame('Привет 😀 支付 ok', Redactor::sanitizeForDisplay("Привет \x1B]0;Привет 😀 支付\x07😀 支付 ok"));

        $utf8Payloads = ['Übung', 'Straße', '😀', 'Привет', '支付'];
        foreach ($utf8Payloads as $idx => $word) {
            $tag = "UTF8TOK{$idx}99";
            $cases = [
                // Raw OSC & DCS containing UTF-8 word between split secret prefix and body
                "sk_\x1B]0;{$word}\x07test_{$tag}",
                "sk_\x1BP{$word}\x1B\\test_{$tag}",
                "HMAC-SHA256 \x1B]0;{$word}\x07sig{$tag}",
                "HMAC-SHA256 \x1BP{$word}\x1B\\sig{$tag}",
                // Percent-encoded ESC + UTF-8 word inside OSC & DCS
                'sk_%1b]0;' . rawurlencode($word) . '%07test_' . $tag,
                'sk_%1bP' . rawurlencode($word) . '%1b%5ctest_' . $tag,
            ];
            foreach ($cases as $raw) {
                $redacted = Redactor::redactSecrets($raw);
                $display = Redactor::sanitizeForDisplay($raw);
                self::assertStringNotContainsString($tag, $redacted, "R2-H1 redactSecrets leaked {$tag} ({$word})");
                self::assertStringContainsString(Redactor::REDACTED, $redacted);
                self::assertStringNotContainsString($tag, $display, "R2-H1 sanitizeForDisplay leaked {$tag} ({$word})");
            }
        }
    }

    public function testUnicodeFormatCharAndOuterWhitespaceHelpersAndProblemDetailsL3(): void
    {
        // M-1 helpers: Format chars (Cf) and ASCII/Unicode outer whitespace
        self::assertTrue(Redactor::containsFormatChar("evt\u{200B}1"));
        self::assertTrue(Redactor::containsFormatChar("evt\u{202E}1"));
        self::assertTrue(Redactor::containsFormatChar("\u{FEFF}evt1"));
        self::assertFalse(Redactor::containsFormatChar('evt_clean_1'));

        self::assertTrue(Redactor::hasOuterWhitespace("\u{00A0}evt1"));
        self::assertTrue(Redactor::hasOuterWhitespace("evt1\u{00A0}"));
        self::assertTrue(Redactor::hasOuterWhitespace("\u{3000}evt1"));
        self::assertTrue(Redactor::hasOuterWhitespace("evt1\u{3000}"));
        self::assertTrue(Redactor::hasOuterWhitespace(' evt1'));
        self::assertFalse(Redactor::hasOuterWhitespace('evt_clean_1'));

        // L-3: ProblemDetails::parseStrict rejects JSON object for "errors": {} while allowing []
        self::assertNull(ProblemDetails::parseStrict('{"status":400,"detail":"Invalid","errors":{}}', 400));
        $emptyListOk = ProblemDetails::parseStrict('{"status":400,"detail":"Invalid","errors":[]}', 400);
        self::assertNotNull($emptyListOk);
        self::assertSame([], $emptyListOk->getFieldErrors());

        // L-3: extraHeaders sanitized immediately with explicitSecrets in constructor
        $explicit = 'custom-unprefixed-secret-token-77';
        $prob = new ProblemDetails(
            400,
            'validation_failed',
            'Bad request',
            'Bad Request',
            null,
            null,
            [],
            ['X-Debug-Hint' => "context {$explicit}", 'Allow' => 'POST'],
            null,
            null,
            [$explicit]
        );
        $hdrs = $prob->getHeaders();
        self::assertSame('POST', $hdrs['Allow']);
        self::assertArrayHasKey('X-Debug-Hint', $hdrs);
        self::assertStringNotContainsString($explicit, $hdrs['X-Debug-Hint']);
        self::assertStringContainsString(Redactor::REDACTED, $hdrs['X-Debug-Hint']);
    }
}
