<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Support;

use InvalidArgumentException;

/**
 * Strictly linear-time O(N) fail-closed secret redactor, Paymos credential validator,
 * and ECMA-48 ANSI/C1/control scrubber.
 *
 * Security invariants:
 * - Strictly O(N) character scanners with zero regex backtracking.
 * - Monotonic OSC and ST watermarks guarantee O(N) performance on adversarial 7-bit and
 *   8-bit C1 CSI, OSC, DCS/SOS/PM/APC, nF ESC, and 2-byte ESC floods (25k floods < 100ms).
 * - Multi-view ANSI/C1/control stripping on every escape-decoded pass catching:
 *   - bare \x1b + CSI and bare \x1b + terminated OSC/DCS/SOS/PM/APC
 *   - VT100 \x1b7/\x1b8 + \x1b<digit> (two_byte_mode='vt100')
 *   - VT100 \x1b7/\x1b8 + \x1bk + CSI/OSC (two_byte_mode='non_alpha')
 *   - \x1b= + \x1bk + OSC (two_byte_mode='non_alnum')
 *   - Selective control-string unwrapping (osc/dcs/sos/pm/apc/apc_bare) catching cross-nested
 *     OSC/DCS/SOS/PM/APC, C1, and 2-byte ESC combinations in strictly O(N) time
 *   - raw 8-bit C1, UTF-8 C1, and percent-encoded variants
 * - Stripped-span gap (origStarts[i] > origEnds[i - 1]) catches prefix-gluing + mid-token
 *   splices with zero false positives on inv_orders_live_1, orders_live_1, task_live_1.
 * - Scoped O(N) quote-nesting stack with strict English contractions (s|t|m|d|re|ve|ll,
 *   I'm/I'd/I've/I'll, o'clock), plural possessives (users'), odd backslash runs >= 3,
 *   raw-only newline reset, and basic/bearer-only RFC 9110 tchar challenge guard.
 * - O(N) Aho-Corasick explicit secret matcher with \r\n/\r/\n/1-space/2-space variants.
 * - Anchored secret prefix detector catching bare 3-char pk_/rk_/sk_/rs_/whsec_/wgt_.
 * - Hardened redactAndTruncate() sanitizing ellipsis with post-concatenation fail-closed check.
 */
final class Redactor
{
    public const REDACTED = '[REDACTED]';
    public const MIN_EXPLICIT_SECRET_LENGTH = 6;
    public const MAX_CREDENTIAL_LENGTH = 256;
    public const MAX_DECODE_PASSES = 6;

    /** @var list<string> */
    public const CREDENTIAL_PREFIXES = [
        'pk_live_',
        'pk_test_',
        'rk_live_',
        'rk_test_',
        'sk_live_',
        'sk_test_',
        'rs_live_',
        'rs_test_',
        'whsec_',
        'wgt_',
    ];

    /** @var list<string> */
    public const SHORT_ANCHORED_PREFIXES = [
        'pk_',
        'rk_',
        'sk_',
        'rs_',
        'whsec_',
        'wgt_',
    ];

    /**
     * O(1) RFC 9110 authentication challenge parameter allowlist.
     *
     * @var array<string, true>
     */
    public const CHALLENGE_PARAM_NAMES = [
        'realm'             => true,
        'charset'           => true,
        'error'             => true,
        'error_description' => true,
        'error_uri'         => true,
        'scope'             => true,
    ];

    private const MAX_CHALLENGE_PARAM_LEN = 17; // strlen('error_description')
    private const MAX_CHALLENGE_VALUE_LEN = 128;
    private const MAX_CONTROL_STRING_LEN = 4096;
    private const MAX_ESC_NF_INTERMEDIATES = 16;

    // 4-bit 2-byte ESC character classes & consumption masks for minimal distinct-view emission
    private const TWO_BYTE_ALPHA = 1;
    private const TWO_BYTE_VT100_78 = 2;
    private const TWO_BYTE_OTHER_DIGIT = 4;
    private const TWO_BYTE_PUNCT = 8;

    /** @var array<string, int> */
    private const TWO_BYTE_MODE_CONSUME_MASK = [
        'all'       => 15,
        'non_alpha' => 14,
        'vt100'     => 10,
        'non_alnum' => 8,
        'none'      => 0,
    ];

    /** @var array<string, true> */
    private const CREDENTIAL_DELIMITERS = [
        '"'  => true,
        '\'' => true,
        '`'  => true,
        '<'  => true,
        '>'  => true,
        ','  => true,
        ';'  => true,
        '('  => true,
        ')'  => true,
        '['  => true,
        ']'  => true,
        '{'  => true,
        '}'  => true,
        '\\' => true,
        '&'  => true,
    ];

    /** @var array<string, true> */
    private const AUTH_SEPARATORS = [
        ' '    => true,
        "\t"   => true,
        "\n"   => true,
        "\r"   => true,
        "\x0B" => true,
        "\x0C" => true,
        '+'    => true,
    ];

    /** @var array<string, true> */
    private const V1_WHITESPACE = [
        ' '    => true,
        "\t"   => true,
        "\n"   => true,
        "\r"   => true,
        "\x0B" => true,
        "\x0C" => true,
    ];

    /** @var array<string, true> */
    private const CHALLENGE_VALUE_BAD_START = [
        ' '  => true,
        "\t" => true,
        "\n" => true,
        "\r" => true,
        ','  => true,
        ';'  => true,
        ':'  => true,
        '}'  => true,
        ']'  => true,
        ')'  => true,
        '"'  => true,
        '\'' => true,
        '\\' => true,
        '<'  => true,
        '>'  => true,
        '&'  => true,
    ];

    /** @var array<string, true> */
    private const CHALLENGE_AFTER_CLOSE_OK = [
        ' '  => true,
        "\t" => true,
        "\n" => true,
        "\r" => true,
        ','  => true,
        ';'  => true,
        ')'  => true,
        ']'  => true,
        '}'  => true,
        '"'  => true,
        '\'' => true,
        '<'  => true,
    ];

    /** @var array<string, true> */
    private const AFTER_STRING_CLOSING_CHARS = [
        ' '  => true,
        "\t" => true,
        "\n" => true,
        "\r" => true,
        ','  => true,
        ';'  => true,
        ':'  => true,
        ')'  => true,
        ']'  => true,
        '}'  => true,
        '>'  => true,
    ];

    /** @var array<string, true> */
    private const ENGLISH_CONTRACTION_TAILS = [
        't'  => true,
        's'  => true,
        'm'  => true,
        'd'  => true,
        're' => true,
        've' => true,
        'll' => true,
    ];

    /** @var array<string, true> */
    private const FIRST_PERSON_I_CONTRACTION_TAILS = [
        'm'  => true,
        'd'  => true,
        've' => true,
        'll' => true,
    ];

    /** @var array<string, string> */
    private const JSON_CONTROL_ESCAPES = [
        'n' => "\n",
        'r' => "\r",
        't' => "\t",
        'b' => "\x08",
        'f' => "\x0C",
    ];

    /** @var array<int, true> */
    private const C1_CONTROL_STRING_INTRODUCERS = [
        0x90 => true,
        0x98 => true,
        0x9D => true,
        0x9E => true,
        0x9F => true,
    ];

    /** @var array<string, true> */
    private const SEVEN_BIT_ST_CHARS = [
        'P' => true,
        'X' => true,
        '^' => true,
        '_' => true,
    ];

    /** @var array<string, true> */
    private const RFC9110_TCHAR_EXTRA = [
        '!'  => true,
        '#'  => true,
        '$'  => true,
        '%'  => true,
        '&'  => true,
        '\'' => true,
        '*'  => true,
        '+'  => true,
        '-'  => true,
        '.'  => true,
        '^'  => true,
        '_'  => true,
        '`'  => true,
        '|'  => true,
        '~'  => true,
    ];

    /** @var array<string, true> */
    private const AUTH_PROSE_STOPWORDS = [
        'authentication' => true,
        'authorization'  => true,
        'basic'          => true,
        'bearer'         => true,
        'credentials'    => true,
        'credential'     => true,
        'token'          => true,
        'tokens'         => true,
        'header'         => true,
        'headers'        => true,
        'scheme'         => true,
        'signature'      => true,
        'signing'        => true,
        'secret'         => true,
        'verification'   => true,
        'digest'         => true,
        'validation'     => true,
        'setup'          => true,
        'mode'           => true,
        'access'         => true,
        'auth'           => true,
        'request'        => true,
        'payload'        => true,
        'mismatch'       => true,
        'missing'        => true,
        'invalid'        => true,
        'required'       => true,
        'failed'         => true,
        'error'          => true,
        'paymos'         => true,
        'expired'        => true,
        'revoked'        => true,
        'refreshed'      => true,
        'format'         => true,
        'type'           => true,
        'prefix'         => true,
        'length'         => true,
        'status'         => true,
    ];

    // -------------------------------------------------------------------------
    // Public control-char, UTF-8, and credential validation helpers
    // -------------------------------------------------------------------------

    /**
     * Return true if the string is invalid UTF-8 or contains C0/DEL/C1 controls
     * or Unicode line/paragraph separators (U+2028/U+2029).
     */
    public static function containsControlChar(?string $value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (preg_match('//u', $value) !== 1) {
            return true;
        }
        if (preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
            return true;
        }
        if (preg_match('/[\x{0080}-\x{009F}\x{2028}\x{2029}]/u', $value) === 1) {
            return true;
        }

        return false;
    }

    /**
     * Return true if the string is invalid UTF-8 or contains any Unicode Format character
     * (General Category Cf: e.g. U+200B ZWSP, U+202E RLO, U+FEFF BOM/ZWNBSP).
     */
    public static function containsFormatChar(?string $value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (preg_match('//u', $value) !== 1) {
            return true;
        }

        return preg_match('/\p{Cf}/u', $value) === 1;
    }

    /**
     * Return true if the string is invalid UTF-8 or has leading/trailing ASCII or Unicode
     * whitespace (including U+00A0 NBSP and U+3000 Ideographic Space).
     */
    public static function hasOuterWhitespace(string $value): bool
    {
        if ($value === '') {
            return false;
        }
        if (preg_match('//u', $value) !== 1) {
            return true;
        }

        return preg_match('/\A[\s\p{Z}\x{0085}]|[\s\p{Z}\x{0085}]\z/u', $value) === 1;
    }

    /**
     * Return true if the string contains any ASCII/Unicode whitespace or disallowed control char.
     */
    public static function containsWhitespaceOrControl(?string $value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (self::containsControlChar($value)) {
            return true;
        }

        return preg_match('/[\s\p{Z}\x{0085}]/u', $value) === 1;
    }

    /**
     * Return true if raw JSON text contains an unpaired \uD800..\uDFFF surrogate escape.
     */
    public static function containsRawLoneJsonSurrogate(?string $value): bool
    {
        if ($value === null || $value === '' || !str_contains($value, '\\')) {
            return false;
        }
        $n = strlen($value);
        for ($i = 0; $i < $n; $i++) {
            if ($value[$i] !== '\\') {
                continue;
            }
            $bsStart = $i;
            while ($i < $n && $value[$i] === '\\') {
                $i++;
            }
            if ((($i - $bsStart) & 1) === 0 || $i >= $n) {
                $i--;
                continue;
            }
            if (($value[$i] === 'u' || $value[$i] === 'U') && $i + 4 < $n && self::isNHexAt($value, $i + 1, 4, $n)) {
                $cu = (int) hexdec(substr($value, $i + 1, 4));
                if ($cu >= 0xD800 && $cu <= 0xDBFF) {
                    if (
                        $i + 10 < $n
                        && $value[$i + 5] === '\\'
                        && ($value[$i + 6] === 'u' || $value[$i + 6] === 'U')
                        && self::isNHexAt($value, $i + 7, 4, $n)
                    ) {
                        $lo = (int) hexdec(substr($value, $i + 7, 4));
                        if ($lo >= 0xDC00 && $lo <= 0xDFFF) {
                            $i += 10;
                            continue;
                        }
                    }

                    return true;
                }
                if ($cu >= 0xDC00 && $cu <= 0xDFFF) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Return true if $value contains a separator-anchored Paymos credential prefix
     * of length >= 3 (pk_, rk_, sk_, rs_, whsec_, wgt_), catching bare 3-char prefixes
     * while preserving benign IDs such as inv_orders_live_1, orders_live_1, task_live_1.
     */
    public static function containsAnchoredSecretPrefix(?string $value): bool
    {
        if ($value === null || strlen($value) < 3) {
            return false;
        }

        $length = strlen($value);
        for ($i = 0; $i <= $length - 3; $i++) {
            if ($i > 0 && self::isAsciiAlnum($value[$i - 1])) {
                continue;
            }
            $c = $value[$i];
            if (
                $c !== 'p' && $c !== 'P'
                && $c !== 'r' && $c !== 'R'
                && $c !== 's' && $c !== 'S'
                && $c !== 'w' && $c !== 'W'
            ) {
                continue;
            }
            foreach (self::SHORT_ANCHORED_PREFIXES as $prefix) {
                if (self::startsWithAsciiCi($value, $i, $prefix)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Strip 7-bit/8-bit ANSI CSI/OSC/DCS/SOS/PM/APC/nF/2-byte ESC sequences, invalid UTF-8
     * bytes, and C0/DEL/C1/U+2028/U+2029 controls in strict O(N) time with monotonic watermarks.
     */
    public static function scrubControlChars(?string $text): string
    {
        if ($text === null || $text === '') {
            return '';
        }

        $length = strlen($text);
        $out = '';
        $oscWm = self::newWatermark(true);
        $stWm = self::newWatermark(false);
        $i = 0;

        while ($i < $length) {
            $b = ord($text[$i]);

            // 7-bit ESC sequence
            if ($b === 0x1B) {
                if ($i + 1 < $length) {
                    $nxt = $text[$i + 1];
                    if ($nxt === ']') {
                        if ($i + 2 < $length && $text[$i + 2] === "\x1B" && ($i + 3 >= $length || $text[$i + 3] !== '\\')) {
                            $i++;
                            continue;
                        }
                        $end = self::scanWatermarkEnd($text, $i + 2, $length, $oscWm);
                        $i = $end >= 0 ? $end : $i + 1;
                        continue;
                    }
                    if (isset(self::SEVEN_BIT_ST_CHARS[$nxt])) {
                        if ($i + 2 < $length && $text[$i + 2] === "\x1B" && ($i + 3 >= $length || $text[$i + 3] !== '\\')) {
                            $i++;
                            continue;
                        }
                        $end = self::scanWatermarkEnd($text, $i + 2, $length, $stWm);
                        $i = $end >= 0 ? $end : $i + 1;
                        continue;
                    }
                }
                [$seqEnd] = self::matchEscOrC1SequenceEnd($text, $i, $length, $oscWm, $stWm, 'all', '');
                $i = $seqEnd !== null ? $seqEnd : $i + 1;
                continue;
            }

            // ASCII fast path
            if ($b < 0x80) {
                if ($b >= 0x20 && $b !== 0x7F) {
                    $out .= $text[$i];
                } elseif ($b === 0x0D || $b === 0x0A || $b === 0x09) {
                    $out .= ' ';
                }
                $i++;
                continue;
            }

            // UTF-8 C1 or raw single-byte 8-bit C1 sequence introducers
            $c1Info = self::inspectC1IntroducerAt($text, $i, $length);
            if ($c1Info !== null) {
                [$c1Code, $c1Len] = $c1Info;
                if ($c1Code === 0x9D) {
                    if ($i + $c1Len < $length) {
                        $nextC1 = self::inspectC1IntroducerAt($text, $i + $c1Len, $length);
                        if ($nextC1 !== null && $nextC1[0] === 0x9D) {
                            $i += $c1Len;
                            continue;
                        }
                    }
                    $end = self::scanWatermarkEnd($text, $i + $c1Len, $length, $oscWm);
                    $i = $end >= 0 ? $end : $i + $c1Len;
                    continue;
                }
                [$seqEnd] = self::matchEscOrC1SequenceEnd($text, $i, $length, $oscWm, $stWm, 'all', '');
                $i = $seqEnd !== null ? $seqEnd : $i + $c1Len;
                continue;
            }

            // Strict RFC 3629 UTF-8 decoding
            [$cp, $seqLen] = self::decodeUtf8At($text, $i, $length);
            if ($cp < 0) {
                $i += $seqLen;
                continue;
            }
            if ($cp === 0x2028 || $cp === 0x2029) {
                $out .= ' ';
            } elseif ($cp > 0x9F) {
                $out .= substr($text, $i, $seqLen);
            }
            $i += $seqLen;
        }

        return $out;
    }

    /**
     * Return a log-safe masked representation of a Paymos key (e.g. "pk_test_****").
     */
    public static function maskKey(?string $key): string
    {
        if ($key === null || trim($key) === '') {
            return '(not configured)';
        }
        if (self::containsControlChar($key)) {
            return '(invalid)';
        }
        $scrubbed = trim(self::scrubControlChars($key));
        if ($scrubbed === '') {
            return '(not configured)';
        }
        foreach (self::CREDENTIAL_PREFIXES as $prefix) {
            if (self::startsWithAsciiCi($scrubbed, 0, $prefix)) {
                return substr($scrubbed, 0, strlen($prefix)) . '****';
            }
        }
        if (strlen($scrubbed) <= 4) {
            return '****';
        }

        return substr($scrubbed, 0, 4) . '****';
    }

    /**
     * Validate and classify a Paymos Merchant API key using strict lowercase prefixes.
     *
     * Accepts pk_live_*, pk_test_*, rk_live_*, and rk_test_*.
     * Rejects widget keys (wgt_*), uppercase prefixes, whitespace, colons, and controls.
     *
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}
     * @throws InvalidArgumentException
     */
    public static function classifyApiKey(string $apiKey): array
    {
        if ($apiKey === '') {
            throw new InvalidArgumentException('API key is required.');
        }
        if (strlen($apiKey) > self::MAX_CREDENTIAL_LENGTH) {
            throw new InvalidArgumentException('API key exceeds maximum allowed length.');
        }
        if (
            self::containsWhitespaceOrControl($apiKey)
            || !self::isPrintableAsciiOnly($apiKey)
            || str_contains($apiKey, ':')
        ) {
            throw new InvalidArgumentException(
                'API key must contain printable ASCII characters without ":", whitespace, or controls.'
            );
        }
        if (self::startsWithAsciiCi($apiKey, 0, 'wgt_')) {
            throw new InvalidArgumentException(
                'Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests.'
            );
        }
        if (preg_match('/\A(pk|rk)_(live|test)_([!-9;-~]+)\z/', $apiKey, $matches) !== 1) {
            throw new InvalidArgumentException(
                'API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_.'
            );
        }

        return [
            'role'        => $matches[1] === 'pk' ? 'payment' : 'payout',
            'environment' => $matches[2] === 'live' ? 'live' : 'sandbox',
            'masked_key'  => self::maskKey($apiKey),
        ];
    }

    /**
     * Validate a Paymos Merchant API signing secret (sk_live_* or sk_test_*).
     *
     * @return 'live'|'sandbox'
     * @throws InvalidArgumentException
     */
    public static function validateApiSecret(string $apiSecret): string
    {
        if ($apiSecret === '') {
            throw new InvalidArgumentException('API secret is required.');
        }
        if (strlen($apiSecret) > self::MAX_CREDENTIAL_LENGTH) {
            throw new InvalidArgumentException('API secret exceeds maximum allowed length.');
        }
        if (self::containsWhitespaceOrControl($apiSecret) || !self::isPrintableAsciiOnly($apiSecret)) {
            throw new InvalidArgumentException(
                'API secret must contain printable non-whitespace ASCII characters without controls.'
            );
        }
        if (preg_match('/\Ask_(live|test)_([\x21-\x7E]+)\z/', $apiSecret, $matches) !== 1) {
            throw new InvalidArgumentException('API secret must use a strict lowercase prefix: sk_live_ or sk_test_.');
        }

        return $matches[1] === 'live' ? 'live' : 'sandbox';
    }

    /**
     * Validate that apiKey and apiSecret are valid and belong to the same environment.
     *
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}
     * @throws InvalidArgumentException
     */
    public static function validateCredentialPair(string $apiKey, string $apiSecret): array
    {
        $meta = self::classifyApiKey($apiKey);
        $secretEnv = self::validateApiSecret($apiSecret);
        if ($meta['environment'] !== $secretEnv) {
            throw new InvalidArgumentException(
                'API key and API secret environments must match (live with sk_live_, test with sk_test_).'
            );
        }

        return $meta;
    }

    /**
     * Validate a Paymos webhook signing secret (whsec_<printable-ascii>).
     *
     * @throws InvalidArgumentException
     */
    public static function validateWebhookSecret(string $secret): string
    {
        if ($secret === '') {
            throw new InvalidArgumentException('Webhook secret is required.');
        }
        if (strlen($secret) > self::MAX_CREDENTIAL_LENGTH) {
            throw new InvalidArgumentException('Webhook secret exceeds maximum allowed length.');
        }
        if (
            self::containsWhitespaceOrControl($secret)
            || !self::isPrintableAsciiOnly($secret)
            || preg_match('/\Awhsec_[\x21-\x7E]+\z/', $secret) !== 1
        ) {
            throw new InvalidArgumentException(
                'Webhook secret must match whsec_<printable-ascii> without whitespace or controls.'
            );
        }

        return $secret;
    }

    // -------------------------------------------------------------------------
    // Public redaction & truncation API
    // -------------------------------------------------------------------------

    /**
     * Return bounded multi-pass escape-decoded text variants (raw + up to 6 passes).
     *
     * @return list<string>
     */
    public static function decodeEscapedVariants(?string $text): array
    {
        if ($text === null || $text === '') {
            return [];
        }
        [$views] = self::buildMappedViews($text, false);
        $result = [];
        foreach ($views as $view) {
            $result[] = $view['text'];
        }

        return $result;
    }

    /**
     * Redact Paymos credentials, auth schemes, webhook v1= signatures, and explicit secrets in O(N).
     *
     * Collects ALL sensitive spans across raw text, up to 6 escape-decoded passes, and
     * multi-view ANSI/C1/control-stripped views BEFORE mutating the string. Fails closed to
     * "[REDACTED]" on deeply nested escape evasion (> 6 passes) or residual sensitive spans.
     *
     * @param list<string> $explicitSecrets
     */
    public static function redactSecrets(?string $text, array $explicitSecrets = []): string
    {
        if ($text === null || $text === '') {
            return '';
        }

        $expanded = self::expandExplicitSecrets($explicitSecrets);
        $ac = $expanded !== [] ? self::buildAhoCorasick($expanded) : null;

        [$views, $exceededDepth] = self::buildMappedViews($text, true);
        if ($exceededDepth) {
            return self::REDACTED;
        }

        $spans = self::collectAllSpansAcrossViews($views, $text, $ac);
        if ($spans === []) {
            return $text;
        }

        $result = self::applySpans($text, $spans);

        [$checkViews, $checkExceeded] = self::buildMappedViews($result, true);
        if ($checkExceeded) {
            return self::REDACTED;
        }
        $residual = self::collectAllSpansAcrossViews($checkViews, $result, $ac);
        if ($residual !== []) {
            return self::REDACTED;
        }

        return $result;
    }

    /**
     * Redact secrets BEFORE stripping ANSI/C1/controls, then re-verify in O(N) time.
     *
     * @param list<string> $explicitSecrets
     */
    public static function sanitizeForDisplay(?string $text, array $explicitSecrets = []): string
    {
        if ($text === null || $text === '') {
            return '';
        }
        $firstPass = self::redactSecrets($text, $explicitSecrets);
        $scrubbed = trim(self::scrubControlChars($firstPass));
        if ($scrubbed === '') {
            return '';
        }

        return self::redactSecrets($scrubbed, $explicitSecrets);
    }

    /**
     * Redact secrets, scrub controls/invalid UTF-8, sanitize ellipsis, and truncate to <= $maxLen
     * Unicode codepoints with post-concatenation fail-closed verification.
     *
     * @param list<string> $explicitSecrets
     * @throws InvalidArgumentException
     */
    public static function redactAndTruncate(
        ?string $text,
        int $maxLen,
        array $explicitSecrets = [],
        string $ellipsis = '...'
    ): string {
        if ($maxLen < 0) {
            throw new InvalidArgumentException('maxLen must be a non-negative integer.');
        }
        if (preg_match('//u', $ellipsis) !== 1) {
            throw new InvalidArgumentException('ellipsis must be valid UTF-8.');
        }
        if ($maxLen === 0 || $text === null || $text === '') {
            return '';
        }

        $sanitized = self::sanitizeForDisplay($text, $explicitSecrets);
        if (self::utf8Length($sanitized) <= $maxLen) {
            return $sanitized;
        }

        $scrubbedEllipsis = self::sanitizeForDisplay($ellipsis, $explicitSecrets);
        $ellipsisScrubbedRaw = self::scrubControlChars($ellipsis);
        $ellipsisWasRedacted = (
            self::redactSecrets($ellipsis, $explicitSecrets) !== $ellipsis
            || self::redactSecrets($ellipsisScrubbedRaw, $explicitSecrets) !== $ellipsisScrubbedRaw
        );
        $cleanEllipsis = $ellipsisWasRedacted ? '...' : $scrubbedEllipsis;
        $cleanEllipsisLen = self::utf8Length($cleanEllipsis);
        $effEllipsis = $cleanEllipsisLen <= $maxLen ? $cleanEllipsis : '';
        $effEllipsisLen = $effEllipsis !== '' ? $cleanEllipsisLen : 0;

        $cutBytes = self::computeSafeSliceCutBytes($sanitized, $maxLen - $effEllipsisLen, $effEllipsis !== '');
        $combined = substr($sanitized, 0, $cutBytes) . $effEllipsis;
        if (self::redactSecrets($combined, $explicitSecrets) === $combined) {
            return $combined;
        }

        if ($effEllipsis !== '...' && $maxLen >= 3) {
            $fallbackCut = self::computeSafeSliceCutBytes($sanitized, $maxLen - 3, true);
            $fallback = substr($sanitized, 0, $fallbackCut) . '...';
            if (self::redactSecrets($fallback, $explicitSecrets) === $fallback) {
                return $fallback;
            }
        }

        $bareCut = self::computeSafeSliceCutBytes($sanitized, $maxLen, false);
        $bare = substr($sanitized, 0, $bareCut);
        if (self::redactSecrets($bare, $explicitSecrets) === $bare) {
            return $bare;
        }

        return strlen(self::REDACTED) <= $maxLen ? self::REDACTED : '';
    }

    public static function utf8Length(string $value): int
    {
        if ($value === '') {
            return 0;
        }
        if (function_exists('mb_strlen')) {
            return mb_strlen($value, 'UTF-8');
        }
        $count = 0;
        $len = strlen($value);
        for ($i = 0; $i < $len; $i++) {
            if ((ord($value[$i]) & 0xC0) !== 0x80) {
                $count++;
            }
        }

        return $count;
    }

    public static function utf16Length(string $value): int
    {
        if ($value === '') {
            return 0;
        }
        if (function_exists('mb_convert_encoding')) {
            $utf16 = mb_convert_encoding($value, 'UTF-16LE', 'UTF-8');

            return intdiv(strlen($utf16), 2);
        }
        $units = 0;
        $len = strlen($value);
        $i = 0;
        while ($i < $len) {
            [$cp, $seqLen] = self::decodeUtf8At($value, $i, $len);
            $units += ($cp > 0xFFFF) ? 2 : 1;
            $i += $seqLen;
        }

        return $units;
    }

    public static function utf8Substr(string $value, int $start, int $maxChars): string
    {
        if ($maxChars <= 0 || $value === '') {
            return '';
        }
        if (function_exists('mb_substr')) {
            return mb_substr($value, $start, $maxChars, 'UTF-8');
        }
        $len = strlen($value);
        $i = 0;
        $cpIdx = 0;
        $byteStart = $len;
        $byteEnd = $len;
        while ($i < $len) {
            if ($cpIdx === $start) {
                $byteStart = $i;
            }
            if ($cpIdx === $start + $maxChars) {
                $byteEnd = $i;
                break;
            }
            [, $seqLen] = self::decodeUtf8At($value, $i, $len);
            $i += $seqLen;
            $cpIdx++;
        }
        if ($byteStart >= $len) {
            return '';
        }

        return substr($value, $byteStart, $byteEnd - $byteStart);
    }

    private static function computeSafeSliceCutBytes(string $sanitized, int $budgetChars, bool $trimTrailingSpace): int
    {
        if ($budgetChars <= 0) {
            return 0;
        }
        $prefixStr = self::utf8Substr($sanitized, 0, $budgetChars);
        $cutBytes = strlen($prefixStr);

        $markerLen = strlen(self::REDACTED);
        $searchPos = 0;
        while (($found = strpos($sanitized, self::REDACTED, $searchPos)) !== false) {
            if ($found >= $cutBytes) {
                break;
            }
            if ($found < $cutBytes && $cutBytes < $found + $markerLen) {
                $cutBytes = $found;
                break;
            }
            $searchPos = $found + $markerLen;
        }

        if ($trimTrailingSpace) {
            while ($cutBytes > 0 && $sanitized[$cutBytes - 1] === ' ') {
                $cutBytes--;
            }
        }

        return $cutBytes;
    }

    // -------------------------------------------------------------------------
    // Monotonic O(N) ECMA-48 control-string & ANSI scanners
    // -------------------------------------------------------------------------

    /**
     * Packed monotonic watermark tuple: [0:allowBel, 1:foundStart, 2:foundEnd, 3:abortAt, 4:scannedUntil].
     *
     * @return array{0:bool, 1:int, 2:int, 3:int, 4:int}
     */
    private static function newWatermark(bool $allowBel): array
    {
        return [$allowBel, -1, -1, -1, 0];
    }

    /**
     * Inspect whether offset $i starts an 8-bit raw C1 or UTF-8-encoded C1 ANSI introducer.
     *
     * @return array{0:int, 1:int}|null [codePoint, byteLength]
     */
    private static function inspectC1IntroducerAt(string $text, int $i, int $length): ?array
    {
        $b = ord($text[$i]);
        if ($b === 0x9B || isset(self::C1_CONTROL_STRING_INTRODUCERS[$b])) {
            return [$b, 1];
        }
        if ($b === 0xC2 && $i + 1 < $length) {
            $b1 = ord($text[$i + 1]);
            if ($b1 === 0x9B || isset(self::C1_CONTROL_STRING_INTRODUCERS[$b1])) {
                return [$b1, 2];
            }
        }

        return null;
    }

    /**
     * @param array{0:bool, 1:int, 2:int, 3:int, 4:int} $wm
     */
    private static function scanWatermarkEnd(string $text, int $contentStart, int $length, array &$wm): int
    {
        if ($wm[1] >= $contentStart) {
            if ($wm[1] - $contentStart <= self::MAX_CONTROL_STRING_LEN) {
                return $wm[2];
            }

            return -1;
        }
        if ($contentStart < $wm[3]) {
            return -1;
        }

        $limit = $contentStart + self::MAX_CONTROL_STRING_LEN;
        if ($limit > $length) {
            $limit = $length;
        }
        $j = $contentStart > $wm[4] ? $contentStart : $wm[4];
        $allowBel = $wm[0];

        while ($j < $limit) {
            $code = ord($text[$j]);
            if ($code < 0x80) {
                if ($allowBel && $code === 0x07) {
                    $wm[1] = $j;
                    $wm[2] = $j + 1;
                    $wm[4] = $j + 1;

                    return $j + 1;
                }
                if ($code === 0x1B) {
                    if ($j + 1 < $length && $text[$j + 1] === '\\') {
                        $wm[1] = $j;
                        $wm[2] = $j + 2;
                        $wm[4] = $j + 2;

                        return $j + 2;
                    }
                    $wm[3] = $j;
                    $wm[4] = $j + 1;

                    return -1;
                }
                if ($code === 0x0A || $code === 0x0D) {
                    $wm[3] = $j;
                    $wm[4] = $j + 1;

                    return -1;
                }
                $j++;
                continue;
            }

            // Handle valid multi-byte UTF-8 and UTF-8 C1 BEFORE raw single-byte 0x90..0x9F checks
            // so UTF-8 continuation bytes (e.g. Ü=C3 9C, ß=C3 9F, П=D0 9F, 😀=F0 9F 98 80, 付=E4 BB 98)
            // are never misclassified as raw 8-bit C1 ST or C1 introducers.
            if ($code >= 0xC2) {
                if ($code === 0xC2 && $j + 1 < $length) {
                    $nb = ord($text[$j + 1]);
                    if ($nb === 0x9C) {
                        $wm[1] = $j;
                        $wm[2] = $j + 2;
                        $wm[4] = $j + 2;

                        return $j + 2;
                    }
                    if ($nb === 0x9B || isset(self::C1_CONTROL_STRING_INTRODUCERS[$nb])) {
                        $wm[3] = $j;
                        $wm[4] = $j + 2;

                        return -1;
                    }
                }
                [$cp, $seqLen] = self::decodeUtf8At($text, $j, $length);
                if ($cp >= 0 && $seqLen > 1) {
                    $j += $seqLen;
                    continue;
                }
                $j++;
                continue;
            }

            if ($code === 0x9C) {
                $wm[1] = $j;
                $wm[2] = $j + 1;
                $wm[4] = $j + 1;

                return $j + 1;
            }
            if ($code === 0x9B || isset(self::C1_CONTROL_STRING_INTRODUCERS[$code])) {
                $wm[3] = $j;
                $wm[4] = $j + 1;

                return -1;
            }
            $j++;
        }

        if ($j >= $length) {
            $wm[3] = $length;
            $wm[4] = $length;
        } else {
            $wm[4] = $j;
        }

        return -1;
    }

    private static function matchCsiTailEnd(string $text, int $start, int $length): ?int
    {
        $j = $start;
        while ($j < $length) {
            $c = ord($text[$j]);
            if ($c < 0x30 || $c > 0x3F) {
                break;
            }
            $j++;
        }
        while ($j < $length) {
            $c = ord($text[$j]);
            if ($c < 0x20 || $c > 0x2F) {
                break;
            }
            $j++;
        }
        if ($j < $length) {
            $c = ord($text[$j]);
            if ($c >= 0x40 && $c <= 0x7E) {
                return $j + 1;
            }
        }

        return null;
    }

    private static function classifyTwoByteEscChar(string $ch): int
    {
        if (($ch >= 'a' && $ch <= 'z') || ($ch >= 'A' && $ch <= 'Z')) {
            return self::TWO_BYTE_ALPHA;
        }
        if ($ch === '7' || $ch === '8') {
            return self::TWO_BYTE_VT100_78;
        }
        if ($ch >= '0' && $ch <= '9') {
            return self::TWO_BYTE_OTHER_DIGIT;
        }

        return self::TWO_BYTE_PUNCT;
    }

    /**
     * Return only alternate two-byte modes whose consumption mask on $twoByteMask differs
     * from 'all' and from previously selected modes.
     *
     * @return list<string>
     */
    private static function selectDistinctAltTwoByteModes(int $twoByteMask): array
    {
        if ($twoByteMask === 0) {
            return [];
        }
        $seenEffective = [$twoByteMask => true];
        $modes = [];
        foreach (['vt100', 'non_alpha', 'non_alnum', 'none'] as $mode) {
            $effective = $twoByteMask & self::TWO_BYTE_MODE_CONSUME_MASK[$mode];
            if (!isset($seenEffective[$effective])) {
                $seenEffective[$effective] = true;
                $modes[] = $mode;
            }
        }

        return $modes;
    }

    /**
     * @param array{0:bool, 1:int, 2:int, 3:int, 4:int} $oscWm
     * @param array{0:bool, 1:int, 2:int, 3:int, 4:int} $stWm
     * @return array{0:?int, 1:int} [endIdxOrNull, twoByteClassBit]
     */
    private static function matchEscOrC1SequenceEnd(
        string $text,
        int $i,
        int $length,
        array &$oscWm,
        array &$stWm,
        string $twoByteMode,
        string $unwrapKind
    ): array {
        $c1 = self::inspectC1IntroducerAt($text, $i, $length);
        if ($c1 !== null) {
            [$c1Code, $c1Len] = $c1;
            if ($c1Code === 0x9B) {
                return [self::matchCsiTailEnd($text, $i + $c1Len, $length), 0];
            }
            $c1Kind = match ($c1Code) {
                0x9D    => 'osc',
                0x90    => 'dcs',
                0x98    => 'sos',
                0x9E    => 'pm',
                0x9F    => 'apc',
                default => '',
            };
            if ($c1Kind !== '' && $unwrapKind === $c1Kind) {
                return [null, 0];
            }
            if ($c1Code === 0x9D) {
                $end = self::scanWatermarkEnd($text, $i + $c1Len, $length, $oscWm);

                return [$end >= 0 ? $end : null, 0];
            }
            $end = self::scanWatermarkEnd($text, $i + $c1Len, $length, $stWm);

            return [$end >= 0 ? $end : null, 0];
        }

        if (ord($text[$i]) !== 0x1B || $i + 1 >= $length) {
            return [null, 0];
        }

        $nxt = $text[$i + 1];
        $nxtCode = ord($nxt);

        if ($nxt === '[') {
            if (
                $i + 1 + strlen(self::REDACTED) <= $length
                && substr_compare($text, self::REDACTED, $i + 1, strlen(self::REDACTED)) === 0
            ) {
                return [null, 0];
            }

            return [self::matchCsiTailEnd($text, $i + 2, $length), 0];
        }
        if ($nxt === ']') {
            if ($unwrapKind === 'osc') {
                return [null, 0];
            }
            $end = self::scanWatermarkEnd($text, $i + 2, $length, $oscWm);

            return [$end >= 0 ? $end : null, 0];
        }
        if (isset(self::SEVEN_BIT_ST_CHARS[$nxt])) {
            $charKind = match ($nxt) {
                'P'     => 'dcs',
                'X'     => 'sos',
                '^'     => 'pm',
                '_'     => 'apc',
                default => '',
            };
            if (($unwrapKind === 'apc_bare' && $nxt === '_') || ($unwrapKind !== '' && $unwrapKind === $charKind)) {
                return [null, 0];
            }
            $end = self::scanWatermarkEnd($text, $i + 2, $length, $stWm);

            return [$end >= 0 ? $end : null, 0];
        }
        if ($nxt === '\\') {
            return [$i + 2, 0];
        }
        if ($nxtCode >= 0x20 && $nxtCode <= 0x2F) {
            $j = $i + 1;
            $limit = min($length, $i + 1 + self::MAX_ESC_NF_INTERMEDIATES);
            while ($j < $limit && ord($text[$j]) >= 0x20 && ord($text[$j]) <= 0x2F) {
                $j++;
            }
            if ($j > $i + 1 && $j < $length && ord($text[$j]) >= 0x30 && ord($text[$j]) <= 0x7E) {
                return [$j + 1, 0];
            }

            return [null, 0];
        }
        if ($nxtCode >= 0x30 && $nxtCode <= 0x7E) {
            $bit = self::classifyTwoByteEscChar($nxt);
            $consumeMask = self::TWO_BYTE_MODE_CONSUME_MASK[$twoByteMode] ?? 0;
            if (($bit & $consumeMask) !== 0) {
                return [$i + 2, $bit];
            }

            return [null, $bit];
        }

        return [null, 0];
    }

    /**
     * Inspect ANSI, C0/C1/invalid-UTF-8 controls, CSI/nF presence, and ECMA-48 control-string
     * kinds in a single O(N) pass.
     *
     * @return array{
     *   has_ansi:bool,
     *   has_other_ctrl:bool,
     *   has_csi_or_nf:bool,
     *   distinct_kinds:list<string>,
     *   has_bare_esc_apc:bool
     * }
     */
    private static function inspectControlFeatures(string $text): array
    {
        $hasAnsi = false;
        $hasOther = false;
        $hasCsiOrNf = false;
        $distinctKinds = [];
        $hasBareEscApc = false;
        $length = strlen($text);
        $i = 0;

        while ($i < $length) {
            $b = ord($text[$i]);
            if ($b === 0x1B) {
                $hasAnsi = true;
                if ($i + 1 < $length) {
                    $nxt = $text[$i + 1];
                    if ($nxt === '[') {
                        $hasCsiOrNf = true;
                    } elseif ($nxt === ']') {
                        $distinctKinds['osc'] = true;
                    } elseif ($nxt === 'P') {
                        $distinctKinds['dcs'] = true;
                    } elseif ($nxt === 'X') {
                        $distinctKinds['sos'] = true;
                    } elseif ($nxt === '^') {
                        $distinctKinds['pm'] = true;
                    } elseif ($nxt === '_') {
                        $distinctKinds['apc'] = true;
                        $hasBareEscApc = true;
                    } else {
                        $nc = ord($nxt);
                        if ($nc >= 0x20 && $nc <= 0x2F) {
                            $hasCsiOrNf = true;
                        }
                    }
                }
                $i++;
                continue;
            }
            if ($b < 0x80) {
                if ($b <= 0x1F || $b === 0x7F) {
                    $hasOther = true;
                }
                $i++;
                continue;
            }
            $c1 = self::inspectC1IntroducerAt($text, $i, $length);
            if ($c1 !== null) {
                $hasAnsi = true;
                if ($c1[0] === 0x9B) {
                    $hasCsiOrNf = true;
                } elseif ($c1[0] === 0x9D) {
                    $distinctKinds['osc'] = true;
                } elseif ($c1[0] === 0x90) {
                    $distinctKinds['dcs'] = true;
                } elseif ($c1[0] === 0x98) {
                    $distinctKinds['sos'] = true;
                } elseif ($c1[0] === 0x9E) {
                    $distinctKinds['pm'] = true;
                } elseif ($c1[0] === 0x9F) {
                    $distinctKinds['apc'] = true;
                }
                $i += $c1[1];
                continue;
            }
            [$cp, $seqLen] = self::decodeUtf8At($text, $i, $length);
            if ($cp < 0 || ($cp >= 0x80 && $cp <= 0x9F) || $cp === 0x2028 || $cp === 0x2029) {
                $hasOther = true;
            }
            $i += $seqLen;
        }

        return [
            'has_ansi'         => $hasAnsi,
            'has_other_ctrl'   => $hasOther,
            'has_csi_or_nf'    => $hasCsiOrNf,
            'distinct_kinds'   => array_keys($distinctKinds),
            'has_bare_esc_apc' => $hasBareEscApc,
        ];
    }

    /**
     * @param array{text:string, starts:list<int>, ends:list<int>} $view
     * @return array{0:?array{text:string, starts:list<int>, ends:list<int>}, 1:int, 2:bool}
     *         [derivedViewOrNull, twoByteClassBitmask, emittedOtherCtrlOrInvalidUtf8]
     */
    private static function buildAnsiOnlyStrippedView(
        array $view,
        string $twoByteMode = 'all',
        string $unwrapKind = ''
    ): array {
        $s = $view['text'];
        $inStarts = $view['starts'];
        $inEnds = $view['ends'];
        $length = strlen($s);

        $out = '';
        $outStarts = [];
        $outEnds = [];
        $oscWm = self::newWatermark(true);
        $stWm = self::newWatermark(false);
        $consumeMask = self::TWO_BYTE_MODE_CONSUME_MASK[$twoByteMode] ?? 0;
        $twoByteMask = 0;
        $emittedOtherCtrl = false;
        $redactedLen = strlen(self::REDACTED);
        $i = 0;

        while ($i < $length) {
            $b = ord($s[$i]);
            if ($b === 0x1B) {
                if ($i + 1 >= $length) {
                    $i++;
                    continue;
                }
                $nxt = $s[$i + 1];
                if ($nxt === '\\') {
                    $i += 2;
                    continue;
                }
                if ($nxt === ']') {
                    if ($unwrapKind === 'osc') {
                        $i += 2;
                        continue;
                    }
                    if ($i + 2 < $length && $s[$i + 2] === "\x1B" && ($i + 3 >= $length || $s[$i + 3] !== '\\')) {
                        $i += 2;
                        continue;
                    }
                    $end = self::scanWatermarkEnd($s, $i + 2, $length, $oscWm);
                    $i = $end >= 0 ? $end : $i + 2;
                    continue;
                }
                if (isset(self::SEVEN_BIT_ST_CHARS[$nxt])) {
                    if ($unwrapKind === 'apc_bare' && $nxt === '_') {
                        $i++;
                        continue;
                    }
                    if (
                        $unwrapKind !== ''
                        && (
                            ($nxt === 'P' && $unwrapKind === 'dcs')
                            || ($nxt === 'X' && $unwrapKind === 'sos')
                            || ($nxt === '^' && $unwrapKind === 'pm')
                            || ($nxt === '_' && $unwrapKind === 'apc')
                        )
                    ) {
                        $i += 2;
                        continue;
                    }
                    if ($i + 2 < $length && $s[$i + 2] === "\x1B" && ($i + 3 >= $length || $s[$i + 3] !== '\\')) {
                        $i++;
                        continue;
                    }
                    $end = self::scanWatermarkEnd($s, $i + 2, $length, $stWm);
                    $i = $end >= 0 ? $end : $i + 1;
                    continue;
                }
                if ($nxt === '[') {
                    if ($i + 1 + $redactedLen <= $length && substr_compare($s, self::REDACTED, $i + 1, $redactedLen) === 0) {
                        $i++;
                        continue;
                    }
                    $csiEnd = self::matchCsiTailEnd($s, $i + 2, $length);
                    $i = $csiEnd !== null ? $csiEnd : $i + 1;
                    continue;
                }
                $nxtCode = ord($nxt);
                if ($nxtCode >= 0x30 && $nxtCode <= 0x7E) {
                    $bit = self::classifyTwoByteEscChar($nxt);
                    $twoByteMask |= $bit;
                    $i = ($bit & $consumeMask) !== 0 ? $i + 2 : $i + 1;
                    continue;
                }
                if ($nxtCode >= 0x20 && $nxtCode <= 0x2F) {
                    $j = $i + 1;
                    $limit = min($length, $i + 1 + self::MAX_ESC_NF_INTERMEDIATES);
                    while ($j < $limit && ord($s[$j]) >= 0x20 && ord($s[$j]) <= 0x2F) {
                        $j++;
                    }
                    if ($j > $i + 1 && $j < $length && ord($s[$j]) >= 0x30 && ord($s[$j]) <= 0x7E) {
                        $i = $j + 1;
                        continue;
                    }
                }
                $i++;
                continue;
            }

            if ($b < 0x80) {
                if ($b === 0x07 && $unwrapKind === 'osc') {
                    $i++;
                    continue;
                }
                if ($b <= 0x1F || $b === 0x7F) {
                    $emittedOtherCtrl = true;
                }
                $out .= $s[$i];
                $outStarts[] = $inStarts[$i];
                $outEnds[] = $inEnds[$i];
                $i++;
                continue;
            }

            if ($b === 0x9C) {
                $i++;
                continue;
            }
            if ($b === 0xC2 && $i + 1 < $length && ord($s[$i + 1]) === 0x9C) {
                $i += 2;
                continue;
            }

            $c1 = self::inspectC1IntroducerAt($s, $i, $length);
            if ($c1 !== null) {
                [$c1Code, $c1Len] = $c1;
                if (
                    $unwrapKind !== ''
                    && (
                        ($c1Code === 0x9D && $unwrapKind === 'osc')
                        || ($c1Code === 0x90 && $unwrapKind === 'dcs')
                        || ($c1Code === 0x98 && $unwrapKind === 'sos')
                        || ($c1Code === 0x9E && $unwrapKind === 'pm')
                        || ($c1Code === 0x9F && $unwrapKind === 'apc')
                    )
                ) {
                    $i += $c1Len;
                    continue;
                }
                if ($c1Code === 0x9B) {
                    $csiEnd = self::matchCsiTailEnd($s, $i + $c1Len, $length);
                    $i = $csiEnd !== null ? $csiEnd : $i + $c1Len;
                    continue;
                }
                if ($c1Code === 0x9D) {
                    if ($i + $c1Len < $length) {
                        $nextC1 = self::inspectC1IntroducerAt($s, $i + $c1Len, $length);
                        if ($nextC1 !== null && $nextC1[0] === 0x9D) {
                            $i += $c1Len;
                            continue;
                        }
                    }
                    $end = self::scanWatermarkEnd($s, $i + $c1Len, $length, $oscWm);
                    $i = $end >= 0 ? $end : $i + $c1Len;
                    continue;
                }
                $end = self::scanWatermarkEnd($s, $i + $c1Len, $length, $stWm);
                $i = $end >= 0 ? $end : $i + $c1Len;
                continue;
            }

            [$cp, $seqLen] = self::decodeUtf8At($s, $i, $length);
            if ($cp >= 0 && $seqLen > 1) {
                if (($cp >= 0x80 && $cp <= 0x9F) || $cp === 0x2028 || $cp === 0x2029) {
                    $emittedOtherCtrl = true;
                }
                for ($k = 0; $k < $seqLen; $k++) {
                    $out .= $s[$i + $k];
                    $outStarts[] = $inStarts[$i + $k];
                    $outEnds[] = $inEnds[$i + $k];
                }
                $i += $seqLen;
                continue;
            }

            $emittedOtherCtrl = true;
            $out .= $s[$i];
            $outStarts[] = $inStarts[$i];
            $outEnds[] = $inEnds[$i];
            $i++;
        }

        if ($out === $s) {
            return [null, $twoByteMask, $emittedOtherCtrl];
        }

        return [['text' => $out, 'starts' => $outStarts, 'ends' => $outEnds], $twoByteMask, $emittedOtherCtrl];
    }

    /**
     * Strip CSI, nF ESC, and 2-byte control-string introducers & ST WITHOUT swallowing bodies or \x1b<letter>.
     *
     * @param array{text:string, starts:list<int>, ends:list<int>} $view
     * @return array{text:string, starts:list<int>, ends:list<int>}|null
     */
    private static function buildBareControlStrippedView(array $view): ?array
    {
        $s = $view['text'];
        $inStarts = $view['starts'];
        $inEnds = $view['ends'];
        $length = strlen($s);

        $out = '';
        $outStarts = [];
        $outEnds = [];
        $redactedLen = strlen(self::REDACTED);
        $i = 0;

        while ($i < $length) {
            $b = ord($s[$i]);
            if ($b === 0x1B) {
                if ($i + 1 >= $length) {
                    $i++;
                    continue;
                }
                $nxt = $s[$i + 1];
                if ($nxt === ']' || $nxt === '\\' || isset(self::SEVEN_BIT_ST_CHARS[$nxt])) {
                    $i += 2;
                    continue;
                }
                if ($nxt === '[') {
                    if ($i + 1 + $redactedLen <= $length && substr_compare($s, self::REDACTED, $i + 1, $redactedLen) === 0) {
                        $i++;
                        continue;
                    }
                    $csiEnd = self::matchCsiTailEnd($s, $i + 2, $length);
                    $i = $csiEnd !== null ? $csiEnd : $i + 1;
                    continue;
                }
                $nxtCode = ord($nxt);
                if ($nxtCode >= 0x20 && $nxtCode <= 0x2F) {
                    $j = $i + 1;
                    $limit = min($length, $i + 1 + self::MAX_ESC_NF_INTERMEDIATES);
                    while ($j < $limit && ord($s[$j]) >= 0x20 && ord($s[$j]) <= 0x2F) {
                        $j++;
                    }
                    if ($j > $i + 1 && $j < $length && ord($s[$j]) >= 0x30 && ord($s[$j]) <= 0x7E) {
                        $i = $j + 1;
                        continue;
                    }
                }
                $i++;
                continue;
            }
            if ($b < 0x80) {
                if ($b >= 0x20 && $b !== 0x7F) {
                    $out .= $s[$i];
                    $outStarts[] = $inStarts[$i];
                    $outEnds[] = $inEnds[$i];
                } elseif ($b === 0x0D || $b === 0x0A || $b === 0x09) {
                    $out .= ' ';
                    $outStarts[] = $inStarts[$i];
                    $outEnds[] = $inEnds[$i];
                }
                $i++;
                continue;
            }

            $c1 = self::inspectC1IntroducerAt($s, $i, $length);
            if ($c1 !== null) {
                if ($c1[0] === 0x9B) {
                    $csiEnd = self::matchCsiTailEnd($s, $i + $c1[1], $length);
                    $i = $csiEnd !== null ? $csiEnd : $i + $c1[1];
                } else {
                    $i += $c1[1];
                }
                continue;
            }

            [$cp, $seqLen] = self::decodeUtf8At($s, $i, $length);
            if ($cp < 0) {
                $i += $seqLen;
                continue;
            }
            if ($cp === 0x2028 || $cp === 0x2029) {
                $out .= ' ';
                $outStarts[] = $inStarts[$i];
                $outEnds[] = $inEnds[$i + $seqLen - 1];
            } elseif ($cp > 0x9F) {
                for ($k = 0; $k < $seqLen; $k++) {
                    $out .= $s[$i + $k];
                    $outStarts[] = $inStarts[$i + $k];
                    $outEnds[] = $inEnds[$i + $k];
                }
            }
            $i += $seqLen;
        }

        if ($out === $s) {
            return null;
        }

        return ['text' => $out, 'starts' => $outStarts, 'ends' => $outEnds];
    }

    /**
     * Strip CSI/nF ESC and lone ESC/C0/DEL/C1 controls WITHOUT consuming ]/P/X/^/_/\.
     *
     * @param array{text:string, starts:list<int>, ends:list<int>} $view
     * @return array{text:string, starts:list<int>, ends:list<int>}|null
     */
    private static function buildCsiNfBareEscView(array $view): ?array
    {
        $s = $view['text'];
        $inStarts = $view['starts'];
        $inEnds = $view['ends'];
        $length = strlen($s);

        $out = '';
        $outStarts = [];
        $outEnds = [];
        $redactedLen = strlen(self::REDACTED);
        $i = 0;

        while ($i < $length) {
            $b = ord($s[$i]);
            if ($b === 0x1B) {
                if ($i + 1 >= $length) {
                    $i++;
                    continue;
                }
                $nxt = $s[$i + 1];
                if ($nxt === '[') {
                    if ($i + 1 + $redactedLen <= $length && substr_compare($s, self::REDACTED, $i + 1, $redactedLen) === 0) {
                        $i++;
                        continue;
                    }
                    $csiEnd = self::matchCsiTailEnd($s, $i + 2, $length);
                    $i = $csiEnd !== null ? $csiEnd : $i + 1;
                    continue;
                }
                $nxtCode = ord($nxt);
                if ($nxtCode >= 0x20 && $nxtCode <= 0x2F) {
                    $j = $i + 1;
                    $limit = min($length, $i + 1 + self::MAX_ESC_NF_INTERMEDIATES);
                    while ($j < $limit && ord($s[$j]) >= 0x20 && ord($s[$j]) <= 0x2F) {
                        $j++;
                    }
                    if ($j > $i + 1 && $j < $length && ord($s[$j]) >= 0x30 && ord($s[$j]) <= 0x7E) {
                        $i = $j + 1;
                        continue;
                    }
                }
                $i++;
                continue;
            }
            if ($b < 0x80) {
                if ($b >= 0x20 && $b !== 0x7F) {
                    $out .= $s[$i];
                    $outStarts[] = $inStarts[$i];
                    $outEnds[] = $inEnds[$i];
                } elseif ($b === 0x0D || $b === 0x0A || $b === 0x09) {
                    $out .= ' ';
                    $outStarts[] = $inStarts[$i];
                    $outEnds[] = $inEnds[$i];
                }
                $i++;
                continue;
            }

            $c1 = self::inspectC1IntroducerAt($s, $i, $length);
            if ($c1 !== null) {
                if ($c1[0] === 0x9B) {
                    $csiEnd = self::matchCsiTailEnd($s, $i + $c1[1], $length);
                    $i = $csiEnd !== null ? $csiEnd : $i + $c1[1];
                } else {
                    $i += $c1[1];
                }
                continue;
            }

            [$cp, $seqLen] = self::decodeUtf8At($s, $i, $length);
            if ($cp < 0) {
                $i += $seqLen;
                continue;
            }
            if ($cp === 0x2028 || $cp === 0x2029) {
                $out .= ' ';
                $outStarts[] = $inStarts[$i];
                $outEnds[] = $inEnds[$i + $seqLen - 1];
            } elseif ($cp > 0x9F) {
                for ($k = 0; $k < $seqLen; $k++) {
                    $out .= $s[$i + $k];
                    $outStarts[] = $inStarts[$i + $k];
                    $outEnds[] = $inEnds[$i + $k];
                }
            }
            $i += $seqLen;
        }

        if ($out === $s) {
            return null;
        }

        return ['text' => $out, 'starts' => $outStarts, 'ends' => $outEnds];
    }

    /**
     * Strip ONLY single C0/DEL/C1 controls and invalid UTF-8 bytes.
     *
     * @param array{text:string, starts:list<int>, ends:list<int>} $view
     * @return array{text:string, starts:list<int>, ends:list<int>}|null
     */
    private static function buildSingleCharControlStrippedView(array $view): ?array
    {
        $s = $view['text'];
        $inStarts = $view['starts'];
        $inEnds = $view['ends'];
        $length = strlen($s);

        $out = '';
        $outStarts = [];
        $outEnds = [];
        $i = 0;

        while ($i < $length) {
            $b = ord($s[$i]);
            if ($b < 0x80) {
                if ($b >= 0x20 && $b !== 0x7F) {
                    $out .= $s[$i];
                    $outStarts[] = $inStarts[$i];
                    $outEnds[] = $inEnds[$i];
                } elseif ($b === 0x0D || $b === 0x0A || $b === 0x09) {
                    $out .= ' ';
                    $outStarts[] = $inStarts[$i];
                    $outEnds[] = $inEnds[$i];
                }
                $i++;
                continue;
            }
            [$cp, $seqLen] = self::decodeUtf8At($s, $i, $length);
            if ($cp < 0) {
                $i += $seqLen;
                continue;
            }
            if ($cp === 0x2028 || $cp === 0x2029) {
                $out .= ' ';
                $outStarts[] = $inStarts[$i];
                $outEnds[] = $inEnds[$i + $seqLen - 1];
            } elseif ($cp > 0x9F) {
                for ($k = 0; $k < $seqLen; $k++) {
                    $out .= $s[$i + $k];
                    $outStarts[] = $inStarts[$i + $k];
                    $outEnds[] = $inEnds[$i + $k];
                }
            }
            $i += $seqLen;
        }

        if ($out === $s) {
            return null;
        }

        return ['text' => $out, 'starts' => $outStarts, 'ends' => $outEnds];
    }

    // -------------------------------------------------------------------------
    // Multi-pass O(N) escape decoder with exact byte-offset mapping
    // -------------------------------------------------------------------------

    /**
     * @return array{0:list<array{text:string, starts:list<int>, ends:list<int>}>, 1:bool}
     */
    private static function buildMappedViews(string $text, bool $includeControlViews): array
    {
        $length = strlen($text);
        $starts = [];
        $ends = [];
        for ($i = 0; $i < $length; $i++) {
            $starts[] = $i;
            $ends[] = $i + 1;
        }

        $initial = ['text' => $text, 'starts' => $starts, 'ends' => $ends];
        $baseViews = [$initial];
        $seenBase = [$text => true];

        if (self::appendBoundedDecodeChain($initial, $baseViews, $seenBase)) {
            return [$baseViews, true];
        }

        if (!$includeControlViews) {
            return [$baseViews, false];
        }

        $allViews = $baseViews;
        $seenAll = $seenBase;

        $pushDerived = static function (?array $candidate) use (&$allViews, &$seenAll): bool {
            if ($candidate === null || $candidate['text'] === '' || isset($seenAll[$candidate['text']])) {
                return false;
            }
            $seenAll[$candidate['text']] = true;
            $allViews[] = $candidate;

            return self::appendBoundedDecodeChain($candidate, $allViews, $seenAll);
        };

        foreach ($baseViews as $base) {
            $feat = self::inspectControlFeatures($base['text']);
            if ($feat['has_ansi']) {
                [$ansiV1, $twoMaskAnsi, $emittedCtrlAnsi] = self::buildAnsiOnlyStrippedView($base, 'all', '');
                if ($pushDerived($ansiV1)) {
                    return [$allViews, true];
                }
                if ($emittedCtrlAnsi && $ansiV1 !== null && $pushDerived(self::buildSingleCharControlStrippedView($ansiV1))) {
                    return [$allViews, true];
                }
                foreach (self::selectDistinctAltTwoByteModes($twoMaskAnsi) as $mode) {
                    [$ansiAlt, , $emittedCtrlAlt] = self::buildAnsiOnlyStrippedView($base, $mode, '');
                    if ($pushDerived($ansiAlt)) {
                        return [$allViews, true];
                    }
                    if ($emittedCtrlAlt && $ansiAlt !== null && $pushDerived(self::buildSingleCharControlStrippedView($ansiAlt))) {
                        return [$allViews, true];
                    }
                }

                $unwrapKinds = [];
                if (count($feat['distinct_kinds']) >= 2 || $twoMaskAnsi !== 0 || $feat['has_csi_or_nf']) {
                    $unwrapKinds = $feat['distinct_kinds'];
                }
                if ($feat['has_bare_esc_apc']) {
                    $unwrapKinds[] = 'apc_bare';
                }

                foreach ($unwrapKinds as $unwrapKind) {
                    [$ansiKind, $twoMaskKind, $emittedCtrlKind] = self::buildAnsiOnlyStrippedView($base, 'all', $unwrapKind);
                    if ($pushDerived($ansiKind)) {
                        return [$allViews, true];
                    }
                    if ($emittedCtrlKind && $ansiKind !== null && $pushDerived(self::buildSingleCharControlStrippedView($ansiKind))) {
                        return [$allViews, true];
                    }
                    foreach (self::selectDistinctAltTwoByteModes($twoMaskKind) as $mode) {
                        [$ansiKindAlt, , $emittedCtrlKindAlt] = self::buildAnsiOnlyStrippedView($base, $mode, $unwrapKind);
                        if ($pushDerived($ansiKindAlt)) {
                            return [$allViews, true];
                        }
                        if (
                            $emittedCtrlKindAlt
                            && $ansiKindAlt !== null
                            && $pushDerived(self::buildSingleCharControlStrippedView($ansiKindAlt))
                        ) {
                            return [$allViews, true];
                        }
                    }
                }

                if ($pushDerived(self::buildBareControlStrippedView($base))) {
                    return [$allViews, true];
                }
                if ($feat['has_csi_or_nf'] && $pushDerived(self::buildCsiNfBareEscView($base))) {
                    return [$allViews, true];
                }
                if ($pushDerived(self::buildSingleCharControlStrippedView($base))) {
                    return [$allViews, true];
                }
            } elseif ($feat['has_other_ctrl']) {
                if ($pushDerived(self::buildSingleCharControlStrippedView($base))) {
                    return [$allViews, true];
                }
            }
        }

        return [$allViews, false];
    }

    /**
     * @param array{text:string, starts:list<int>, ends:list<int>}       $startView
     * @param list<array{text:string, starts:list<int>, ends:list<int>}> $outViews
     * @param array<string, true>                                        $seenTexts
     */
    private static function appendBoundedDecodeChain(array $startView, array &$outViews, array &$seenTexts): bool
    {
        if (!str_contains($startView['text'], '\\') && !str_contains($startView['text'], '%')) {
            return false;
        }
        $current = $startView;
        for ($pass = 0; $pass < self::MAX_DECODE_PASSES; $pass++) {
            if (!self::hasDecodableEscape($current['text'])) {
                return false;
            }
            [$next, $changed] = self::decodeOneMappedPass($current);
            if (!$changed || $next['text'] === $current['text']) {
                return false;
            }
            if (!isset($seenTexts[$next['text']])) {
                $seenTexts[$next['text']] = true;
                $outViews[] = $next;
            }
            $current = $next;
        }
        if (self::hasDecodableEscape($current['text'])) {
            [$probe, $probeChanged] = self::decodeOneMappedPass($current);
            if ($probeChanged && $probe['text'] !== $current['text']) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array{0:int, 1:int}|null
     */
    private static function parseBracedUnicode(string $s, int $braceIdx, int $length): ?array
    {
        if ($braceIdx >= $length || $s[$braceIdx] !== '{') {
            return null;
        }
        $p = $braceIdx + 1;
        $sawZero = false;
        while ($p < $length && $s[$p] === '0') {
            $sawZero = true;
            $p++;
        }
        $sigStart = $p;
        $sigDigits = 0;
        while ($p < $length && $sigDigits < 6 && self::isHexByte(ord($s[$p]))) {
            $p++;
            $sigDigits++;
        }
        if ((!$sawZero && $sigDigits === 0) || $p >= $length || $s[$p] !== '}') {
            return null;
        }
        $cp = $sigDigits === 0 ? 0 : (int) hexdec(substr($s, $sigStart, $sigDigits));
        if ($cp > 0x10FFFF) {
            return null;
        }

        return [$p, $cp];
    }

    private static function parse8HexUnicode(string $s, int $start, int $length): ?int
    {
        if (!self::isNHexAt($s, $start, 8, $length)) {
            return null;
        }
        $cp = (int) hexdec(substr($s, $start, 8));
        if ($cp > 0x10FFFF) {
            return null;
        }

        return $cp;
    }

    private static function isNonQuoteEscapeTargetAt(string $s, int $pos, int $length): bool
    {
        if ($pos >= $length) {
            return false;
        }
        $ch = $s[$pos];

        return $ch === '/'
            || isset(self::JSON_CONTROL_ESCAPES[$ch])
            || (($ch === 'x' || $ch === 'X') && self::isNHexAt($s, $pos + 1, 2, $length))
            || ($ch === 'U' && self::parse8HexUnicode($s, $pos + 1, $length) !== null)
            || (
                ($ch === 'u' || $ch === 'U')
                && (self::isNHexAt($s, $pos + 1, 4, $length) || self::parseBracedUnicode($s, $pos + 1, $length) !== null)
            );
    }

    private static function hasDecodableEscape(string $s): bool
    {
        $length = strlen($s);
        $i = 0;
        while ($i < $length) {
            $ch = $s[$i];
            if ($ch === '%' && self::isValidPercentAt($s, $i, $length)) {
                return true;
            }
            if ($ch === '\\') {
                $runEnd = $i + 1;
                while ($runEnd < $length && $s[$runEnd] === '\\') {
                    $runEnd++;
                }
                if ($runEnd < $length) {
                    $after = $s[$runEnd];
                    if ($after === '"' || $after === '\'') {
                        if ((($runEnd - $i) & 1) === 1) {
                            return true;
                        }
                        $i = $runEnd + 1;
                        continue;
                    }
                    if (self::isNonQuoteEscapeTargetAt($s, $runEnd, $length)) {
                        return true;
                    }
                }
                $i = $runEnd;
                continue;
            }
            $i++;
        }

        return false;
    }

    /**
     * @param array{text:string, starts:list<int>, ends:list<int>} $view
     * @return array{0:array{text:string, starts:list<int>, ends:list<int>}, 1:bool}
     */
    private static function decodeOneMappedPass(array $view): array
    {
        $s = $view['text'];
        $inStarts = $view['starts'];
        $inEnds = $view['ends'];
        $length = strlen($s);

        $out = '';
        $outStarts = [];
        $outEnds = [];
        $changed = false;
        $i = 0;

        while ($i < $length) {
            $ch = $s[$i];

            // 1. Contiguous backslash runs (preserving even runs before quotes verbatim)
            if ($ch === '\\') {
                $runEnd = $i + 1;
                while ($runEnd < $length && $s[$runEnd] === '\\') {
                    $runEnd++;
                }
                $runLen = $runEnd - $i;
                $after = $runEnd < $length ? $s[$runEnd] : '';
                if ($after === '"' || $after === '\'') {
                    if (($runLen & 1) === 1) {
                        $pairs = intdiv($runLen, 2);
                        for ($pairIdx = 0; $pairIdx < $pairs; $pairIdx++) {
                            $p0 = $i + (2 * $pairIdx);
                            $out .= '\\';
                            $outStarts[] = $inStarts[$p0];
                            $outEnds[] = $inEnds[$p0 + 1];
                        }
                        $out .= $after;
                        $outStarts[] = $inStarts[$runEnd - 1];
                        $outEnds[] = $inEnds[$runEnd];
                        $changed = true;
                        $i = $runEnd + 1;
                        continue;
                    }
                    for ($j = $i; $j < $runEnd; $j++) {
                        $out .= '\\';
                        $outStarts[] = $inStarts[$j];
                        $outEnds[] = $inEnds[$j];
                    }
                    $i = $runEnd;
                    continue;
                }
                if ($runLen >= 2) {
                    if (self::isNonQuoteEscapeTargetAt($s, $runEnd, $length)) {
                        $pairs = intdiv($runLen, 2);
                        for ($pairIdx = 0; $pairIdx < $pairs; $pairIdx++) {
                            $p0 = $i + (2 * $pairIdx);
                            $out .= '\\';
                            $outStarts[] = $inStarts[$p0];
                            $outEnds[] = $inEnds[$p0 + 1];
                        }
                        $changed = true;
                        $i += 2 * $pairs;
                        continue;
                    }
                    for ($j = $i; $j < $runEnd; $j++) {
                        $out .= '\\';
                        $outStarts[] = $inStarts[$j];
                        $outEnds[] = $inEnds[$j];
                    }
                    $i = $runEnd;
                    continue;
                }
            }

            // 2. Braced Unicode escape \u{000...HEX}
            if ($ch === '\\' && $i + 1 < $length && ($s[$i + 1] === 'u' || $s[$i + 1] === 'U')) {
                $braced = self::parseBracedUnicode($s, $i + 2, $length);
                if ($braced !== null) {
                    [$closeBrace, $cp] = $braced;
                    $emitted = self::encodeCodePoint($cp);
                    $spanStart = $inStarts[$i];
                    $spanEnd = $inEnds[$closeBrace];
                    $emLen = strlen($emitted);
                    $out .= $emitted;
                    for ($k = 0; $k < $emLen; $k++) {
                        $outStarts[] = $spanStart;
                        $outEnds[] = $spanEnd;
                    }
                    $changed = true;
                    $i = $closeBrace + 1;
                    continue;
                }
            }

            // 3a. 8-hex Unicode escape \UXXXXXXXX (decoded BEFORE 4-hex \uXXXX)
            if ($ch === '\\' && $i + 1 < $length && $s[$i + 1] === 'U') {
                $cp8 = self::parse8HexUnicode($s, $i + 2, $length);
                if ($cp8 !== null) {
                    $emitted = self::encodeCodePoint($cp8);
                    $spanStart = $inStarts[$i];
                    $spanEnd = $inEnds[$i + 9];
                    $emLen = strlen($emitted);
                    $out .= $emitted;
                    for ($k = 0; $k < $emLen; $k++) {
                        $outStarts[] = $spanStart;
                        $outEnds[] = $spanEnd;
                    }
                    $changed = true;
                    $i += 10;
                    continue;
                }
            }

            // 3b. 4-hex Unicode escape \uXXXX (with surrogate pair combining)
            if (
                $ch === '\\'
                && $i + 1 < $length
                && ($s[$i + 1] === 'u' || $s[$i + 1] === 'U')
                && self::isNHexAt($s, $i + 2, 4, $length)
            ) {
                $codeUnit = (int) hexdec(substr($s, $i + 2, 4));
                if (
                    $codeUnit >= 0xD800
                    && $codeUnit <= 0xDBFF
                    && $i + 11 < $length
                    && $s[$i + 6] === '\\'
                    && ($s[$i + 7] === 'u' || $s[$i + 7] === 'U')
                    && self::isNHexAt($s, $i + 8, 4, $length)
                ) {
                    $lowUnit = (int) hexdec(substr($s, $i + 8, 4));
                    if ($lowUnit >= 0xDC00 && $lowUnit <= 0xDFFF) {
                        $combined = 0x10000 + (($codeUnit - 0xD800) << 10) + ($lowUnit - 0xDC00);
                        $emitted = self::encodeCodePoint($combined);
                        $spanStart = $inStarts[$i];
                        $spanEnd = $inEnds[$i + 11];
                        $emLen = strlen($emitted);
                        $out .= $emitted;
                        for ($k = 0; $k < $emLen; $k++) {
                            $outStarts[] = $spanStart;
                            $outEnds[] = $spanEnd;
                        }
                        $changed = true;
                        $i += 12;
                        continue;
                    }
                }
                $emitted = self::encodeCodePoint($codeUnit);
                $spanStart = $inStarts[$i];
                $spanEnd = $inEnds[$i + 5];
                $emLen = strlen($emitted);
                $out .= $emitted;
                for ($k = 0; $k < $emLen; $k++) {
                    $outStarts[] = $spanStart;
                    $outEnds[] = $spanEnd;
                }
                $changed = true;
                $i += 6;
                continue;
            }

            // 4. 2-hex escape \xXX
            if (
                $ch === '\\'
                && $i + 1 < $length
                && ($s[$i + 1] === 'x' || $s[$i + 1] === 'X')
                && self::isNHexAt($s, $i + 2, 2, $length)
            ) {
                $cp = (int) hexdec(substr($s, $i + 2, 2));
                $emitted = self::encodeCodePoint($cp);
                $spanStart = $inStarts[$i];
                $spanEnd = $inEnds[$i + 3];
                $emLen = strlen($emitted);
                $out .= $emitted;
                for ($k = 0; $k < $emLen; $k++) {
                    $outStarts[] = $spanStart;
                    $outEnds[] = $spanEnd;
                }
                $changed = true;
                $i += 4;
                continue;
            }

            // 5. JSON escaped slash \/, escaped quotes, and single-char control escapes
            if ($ch === '\\' && $i + 1 < $length) {
                $nxt = $s[$i + 1];
                if ($nxt === '/' || $nxt === '"' || $nxt === '\'') {
                    $out .= $nxt;
                    $outStarts[] = $inStarts[$i];
                    $outEnds[] = $inEnds[$i + 1];
                    $changed = true;
                    $i += 2;
                    continue;
                }
                if (isset(self::JSON_CONTROL_ESCAPES[$nxt])) {
                    $out .= self::JSON_CONTROL_ESCAPES[$nxt];
                    $outStarts[] = $inStarts[$i];
                    $outEnds[] = $inEnds[$i + 1];
                    $changed = true;
                    $i += 2;
                    continue;
                }
            }

            // 6. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 / raw C1 sequence)
            if ($ch === '%' && self::isValidPercentAt($s, $i, $length)) {
                $byteVal = (self::hexValue($s[$i + 1]) << 4) | self::hexValue($s[$i + 2]);
                if ($byteVal < 0x80) {
                    $out .= chr($byteVal);
                    $outStarts[] = $inStarts[$i];
                    $outEnds[] = $inEnds[$i + 2];
                    $changed = true;
                    $i += 3;
                } else {
                    $runStart = $i;
                    $rawBytes = '';
                    while ($i < $length && self::isValidPercentAt($s, $i, $length)) {
                        $b = (self::hexValue($s[$i + 1]) << 4) | self::hexValue($s[$i + 2]);
                        if ($b < 0x80) {
                            break;
                        }
                        $rawBytes .= chr($b);
                        $i += 3;
                    }
                    $decodedRun = self::sanitizeUtf8OrC1Bytes($rawBytes);
                    $spanStart = $inStarts[$runStart];
                    $spanEnd = $inEnds[$i - 1];
                    $runLen = strlen($decodedRun);
                    $out .= $decodedRun;
                    for ($k = 0; $k < $runLen; $k++) {
                        $outStarts[] = $spanStart;
                        $outEnds[] = $spanEnd;
                    }
                    $changed = true;
                }
                continue;
            }

            $out .= $ch;
            $outStarts[] = $inStarts[$i];
            $outEnds[] = $inEnds[$i];
            $i++;
        }

        return [
            ['text' => $out, 'starts' => $outStarts, 'ends' => $outEnds],
            $changed,
        ];
    }

    // -------------------------------------------------------------------------
    // O(N) Aho-Corasick explicit secret matcher & variant expansion
    // -------------------------------------------------------------------------

    /**
     * Expand explicit secrets (>= 6 chars) across raw, newline/space, JSON, URL, Base64, and scrubbed variants.
     *
     * @param list<string> $secrets
     * @return list<string>
     */
    private static function expandExplicitSecrets(array $secrets): array
    {
        $variants = [];
        $redactedUpper = strtoupper(self::REDACTED);

        $add = static function (?string $candidate) use (&$variants, $redactedUpper): void {
            if ($candidate === null || strlen($candidate) < self::MIN_EXPLICIT_SECRET_LENGTH) {
                return;
            }
            if (trim($candidate) === '') {
                return;
            }
            if (str_contains($redactedUpper, strtoupper($candidate))) {
                return;
            }
            $variants[$candidate] = true;
        };

        $expandOne = static function (string $base) use ($add, $redactedUpper): void {
            if (
                strlen($base) < self::MIN_EXPLICIT_SECRET_LENGTH
                || trim($base) === ''
                || str_contains($redactedUpper, strtoupper($base))
            ) {
                return;
            }
            $add($base);

            if (preg_match('//u', $base) === 1) {
                $jsonUtf8 = json_encode($base, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                if (is_string($jsonUtf8) && strlen($jsonUtf8) >= 2) {
                    $inner = substr($jsonUtf8, 1, -1);
                    $add($inner);
                    if (str_contains($inner, '/')) {
                        $add(str_replace('/', '\\/', $inner));
                    }
                }
                $jsonAscii = json_encode($base);
                if (is_string($jsonAscii) && strlen($jsonAscii) >= 2) {
                    $add(substr($jsonAscii, 1, -1));
                }
            }
            if (str_contains($base, '/')) {
                $add(str_replace('/', '\\/', $base));
            }

            $pct = rawurlencode($base);
            $pctLower = preg_replace_callback(
                '/%[0-9A-F]{2}/',
                static fn(array $m): string => strtolower($m[0]),
                $pct
            ) ?? $pct;
            $add($pct);
            $add($pctLower);
            $add(rawurlencode($pct));

            $formPct = urlencode($base);
            if ($formPct !== $pct) {
                $add($formPct);
                $formPctLower = preg_replace_callback(
                    '/%[0-9A-F]{2}/',
                    static fn(array $m): string => strtolower($m[0]),
                    $formPct
                ) ?? $formPct;
                $add($formPctLower);
            }

            $b64 = base64_encode($base);
            $add($b64);
            $add(rtrim(strtr($b64, '+/', '-_'), '='));
        };

        $expandWithTrim = static function (string $candidate) use ($expandOne): void {
            $expandOne($candidate);
            $trimmed = trim($candidate);
            if ($trimmed !== $candidate) {
                $expandOne($trimmed);
            }
        };

        foreach ($secrets as $item) {
            if (!is_string($item) || $item === '') {
                continue;
            }
            $expandWithTrim($item);
            if (str_contains($item, "\r") || str_contains($item, "\n")) {
                $lf = str_replace("\r", "\n", str_replace("\r\n", "\n", $item));
                if ($lf !== $item) {
                    $expandWithTrim($lf);
                }
                $crlf = str_replace("\n", "\r\n", $lf);
                if ($crlf !== $item && $crlf !== $lf) {
                    $expandWithTrim($crlf);
                }
                $cr = str_replace("\n", "\r", $lf);
                if ($cr !== $item && $cr !== $lf) {
                    $expandWithTrim($cr);
                }
                $expandWithTrim(str_replace("\n", ' ', $lf));
                $expandWithTrim(str_replace("\n", '  ', $lf));
                $scrubbedLf = self::scrubControlChars($lf);
                if ($scrubbedLf !== '' && $scrubbedLf !== $lf) {
                    $expandWithTrim($scrubbedLf);
                }
            }
            if (self::containsControlChar($item)) {
                $scrubbed = self::scrubControlChars($item);
                if ($scrubbed !== '' && $scrubbed !== $item) {
                    $expandWithTrim($scrubbed);
                }
            }
        }

        return array_keys($variants);
    }

    /**
     * Build a byte-level Aho-Corasick automaton guaranteeing strict O(N + sum|P|) matching.
     *
     * @param list<string> $patterns
     * @return array{next:list<array<int, int>>, fail:list<int>, max_len:list<int>}
     */
    private static function buildAhoCorasick(array $patterns): array
    {
        $next = [[]];
        $fail = [0];
        $maxLen = [0];

        foreach ($patterns as $pattern) {
            $pLen = strlen($pattern);
            if ($pLen === 0) {
                continue;
            }
            $state = 0;
            for ($k = 0; $k < $pLen; $k++) {
                $byte = ord($pattern[$k]);
                if (!isset($next[$state][$byte])) {
                    $nxt = count($next);
                    $next[$state][$byte] = $nxt;
                    $next[] = [];
                    $fail[] = 0;
                    $maxLen[] = 0;
                }
                $state = $next[$state][$byte];
            }
            if ($pLen > $maxLen[$state]) {
                $maxLen[$state] = $pLen;
            }
        }

        $queue = [];
        $head = 0;
        foreach ($next[0] as $child) {
            $fail[$child] = 0;
            $queue[] = $child;
        }

        while ($head < count($queue)) {
            $current = $queue[$head++];
            $curFail = $fail[$current];
            foreach ($next[$current] as $byte => $child) {
                $f = $curFail;
                while ($f !== 0 && !isset($next[$f][$byte])) {
                    $f = $fail[$f];
                }
                $failTarget = $next[$f][$byte] ?? 0;
                $fail[$child] = $failTarget;
                if ($maxLen[$failTarget] > $maxLen[$child]) {
                    $maxLen[$child] = $maxLen[$failTarget];
                }
                $queue[] = $child;
            }
        }

        return ['next' => $next, 'fail' => $fail, 'max_len' => $maxLen];
    }

    /**
     * @param array{text:string, starts:list<int>, ends:list<int>}                  $view
     * @param array{next:list<array<int, int>>, fail:list<int>, max_len:list<int>} $ac
     * @param list<array{0:int, 1:int}>                                            $outSpans
     */
    private static function collectExplicitSecretSpans(array $view, array $ac, array &$outSpans): void
    {
        $next = $ac['next'];
        if (count($next) <= 1) {
            return;
        }
        $fail = $ac['fail'];
        $maxLen = $ac['max_len'];
        $s = $view['text'];
        $os = $view['starts'];
        $oe = $view['ends'];
        $len = strlen($s);
        $state = 0;

        for ($i = 0; $i < $len; $i++) {
            $byte = ord($s[$i]);
            while ($state !== 0 && !isset($next[$state][$byte])) {
                $state = $fail[$state];
            }
            $state = $next[$state][$byte] ?? 0;
            $mLen = $maxLen[$state];
            if ($mLen > 0) {
                $startIdx = $i - $mLen + 1;
                $outSpans[] = [$os[$startIdx], $oe[$i]];
            }
        }
    }

    // -------------------------------------------------------------------------
    // Strictly O(N) span collectors (executed uniformly over every mapped view)
    // -------------------------------------------------------------------------

    /**
     * @param list<array{text:string, starts:list<int>, ends:list<int>}>                $views
     * @param array{next:list<array<int, int>>, fail:list<int>, max_len:list<int>}|null $ac
     * @return list<array{0:int, 1:int}>
     */
    private static function collectAllSpansAcrossViews(array $views, string $rawText, ?array $ac): array
    {
        $spans = [];
        foreach ($views as $view) {
            if ($ac !== null) {
                self::collectExplicitSecretSpans($view, $ac, $spans);
            }
            self::collectAuthSchemeSpans($view, $rawText, $spans);
            self::collectV1HexSpans($view, $spans);
            self::collectCredentialPrefixSpans($view, $spans);
        }

        return $spans;
    }

    /**
     * Return true if s[$i] starts on a token boundary (including across a stripped ANSI/control gap).
     *
     * @param list<int> $os
     * @param list<int> $oe
     */
    private static function hasLeftBoundary(string $s, array $os, array $oe, int $i, bool $allowUnderscore): bool
    {
        if ($i === 0) {
            return true;
        }
        if ($os[$i] > $oe[$i - 1]) {
            return true;
        }
        $prev = $s[$i - 1];
        if (self::isAsciiAlnum($prev)) {
            return false;
        }
        if (!$allowUnderscore && $prev === '_') {
            return false;
        }

        return true;
    }

    private static function isStringLiteralPrefixBefore(string $s, int $prevIdx): bool
    {
        if ($prevIdx < 0) {
            return false;
        }
        $c1 = strtolower($s[$prevIdx]);
        if ($c1 !== 'b' && $c1 !== 'r' && $c1 !== 'f' && $c1 !== 'u') {
            return false;
        }
        if ($prevIdx === 0 || (!self::isAsciiAlnum($s[$prevIdx - 1]) && $s[$prevIdx - 1] !== '_')) {
            return true;
        }
        $c0 = strtolower($s[$prevIdx - 1]);
        if (($c0 === 'r' && ($c1 === 'b' || $c1 === 'f')) || (($c0 === 'b' || $c0 === 'f') && $c1 === 'r')) {
            if ($prevIdx === 1 || (!self::isAsciiAlnum($s[$prevIdx - 2]) && $s[$prevIdx - 2] !== '_')) {
                return true;
            }
        }

        return false;
    }

    private static function isEnglishApostropheAt(
        string $s,
        int $prevIdx,
        int $quoteIdx,
        bool $isSquoteOpenAtLevel
    ): bool {
        $length = strlen($s);
        if ($prevIdx < 0 || $quoteIdx >= $length || $s[$quoteIdx] !== '\'') {
            return false;
        }
        if ($quoteIdx + 1 < $length && self::isAdjacentAuthScheme($s, $quoteIdx + 1, $length)) {
            return false;
        }
        if (
            $quoteIdx + 1 < $length
            && self::isAsciiAlpha($s[$prevIdx])
            && self::isAsciiAlpha($s[$quoteIdx + 1])
        ) {
            if (self::isStringLiteralPrefixBefore($s, $prevIdx)) {
                return false;
            }
            $hasPrevAlpha = $prevIdx >= 1 && self::isAsciiAlpha($s[$prevIdx - 1]);
            $hasPrevWordChar = $prevIdx >= 1 && (self::isAsciiAlnum($s[$prevIdx - 1]) || $s[$prevIdx - 1] === '_');
            if (!$hasPrevAlpha) {
                if ($hasPrevWordChar) {
                    return false;
                }
                $stem = strtolower($s[$prevIdx]);
                if ($stem === 'o') {
                    return $quoteIdx + 6 <= $length
                        && self::startsWithAsciiCi($s, $quoteIdx + 1, 'clock')
                        && ($quoteIdx + 6 === $length || !self::isAsciiAlnum($s[$quoteIdx + 6]));
                }
                if ($stem === 'i') {
                    $tailEnd = $quoteIdx + 1;
                    while ($tailEnd < $length && ($tailEnd - ($quoteIdx + 1)) < 3 && self::isAsciiAlpha($s[$tailEnd])) {
                        $tailEnd++;
                    }
                    if ($tailEnd < $length && self::isAsciiAlnum($s[$tailEnd])) {
                        return false;
                    }
                    $tail = strtolower(substr($s, $quoteIdx + 1, $tailEnd - ($quoteIdx + 1)));

                    return isset(self::FIRST_PERSON_I_CONTRACTION_TAILS[$tail]);
                }

                return false;
            }

            $tailEnd = $quoteIdx + 1;
            while ($tailEnd < $length && ($tailEnd - ($quoteIdx + 1)) < 3 && self::isAsciiAlpha($s[$tailEnd])) {
                $tailEnd++;
            }
            if ($tailEnd < $length && self::isAsciiAlnum($s[$tailEnd])) {
                return false;
            }
            $tail = strtolower(substr($s, $quoteIdx + 1, $tailEnd - ($quoteIdx + 1)));

            return isset(self::ENGLISH_CONTRACTION_TAILS[$tail]);
        }

        if (
            !$isSquoteOpenAtLevel
            && $prevIdx >= 1
            && self::isAsciiAlpha($s[$prevIdx - 1])
            && ($s[$prevIdx] === 's' || $s[$prevIdx] === 'S')
            && ($quoteIdx + 1 >= $length || !self::isAsciiAlnum($s[$quoteIdx + 1]))
        ) {
            return true;
        }

        return false;
    }

    /**
     * @param list<array{0:string, 1:int}> $stack
     */
    private static function parityFindIndex(array $stack, string $q, int $key): int
    {
        for ($idx = count($stack) - 1; $idx >= 0; $idx--) {
            if ($stack[$idx][0] === $q && $stack[$idx][1] === $key) {
                return $idx;
            }
        }

        return -1;
    }

    /**
     * @param list<array{0:string, 1:int}> $stack
     */
    private static function parityToggle(array &$stack, string $q, int $key): void
    {
        $idx = self::parityFindIndex($stack, $q, $key);
        if ($idx !== -1) {
            array_splice($stack, $idx);
        } else {
            $stack[] = [$q, $key];
        }
    }

    /**
     * @param list<array{0:string, 1:int}> $stack
     */
    private static function parityIsOpen(array $stack, string $q, int $key): bool
    {
        if ($q !== '"' && $q !== '\'') {
            return false;
        }

        return self::parityFindIndex($stack, $q, $key) !== -1;
    }

    /**
     * Advance the scoped O(N) quote-nesting stack to byte offset $target.
     *
     * @param array{stack:list<array{0:string, 1:int}>, cursor:int} $parity
     * @param array{text:string, starts:list<int>, ends:list<int>}  $view
     */
    private static function parityAdvanceTo(array &$parity, array $view, string $rawText, int $target): void
    {
        $s = $view['text'];
        $os = $view['starts'];
        $oe = $view['ends'];
        $length = strlen($s);
        $limit = $target < $length ? $target : $length;

        while ($parity['cursor'] < $limit) {
            $idx = $parity['cursor'];
            $ch = $s[$idx];
            $origSpanLen = $oe[$idx] - $os[$idx];

            // Raw-only newline reset (raw LF/CR resets parity; decoded escapes \n/\r/%0a do NOT)
            if ($origSpanLen === 1) {
                $rawCh = $rawText[$os[$idx]];
                if ($rawCh === "\n" || $rawCh === "\r") {
                    $parity['stack'] = [];
                    $parity['cursor']++;
                    continue;
                }
            }

            if ($ch === '\\') {
                $bsEnd = $idx + 1;
                while ($bsEnd < $limit && $s[$bsEnd] === '\\') {
                    $bsEnd++;
                }
                $bs = $bsEnd - $idx;
                if ($bsEnd < $limit && ($s[$bsEnd] === '"' || $s[$bsEnd] === '\'')) {
                    $q = $s[$bsEnd];
                    if (($bs & 1) === 0) {
                        $qRawLen = $oe[$bsEnd] - $os[$bsEnd];
                        if (!($q === '\'' && self::isEnglishApostropheAt($s, $idx - 1, $bsEnd, self::parityIsOpen($parity['stack'], '\'', $qRawLen)))) {
                            self::parityToggle($parity['stack'], $q, $qRawLen);
                        }
                    } elseif ($bs === 1) {
                        $singleKey = $oe[$bsEnd] - $os[$idx];
                        if (!($q === '\'' && self::isEnglishApostropheAt($s, $idx - 1, $bsEnd, self::parityIsOpen($parity['stack'], '\'', $singleKey)))) {
                            self::parityToggle($parity['stack'], $q, $singleKey);
                        }
                    } else {
                        $fullKey = $oe[$bsEnd] - $os[$idx];
                        $fullIdx = self::parityFindIndex($parity['stack'], $q, $fullKey);
                        $afterChar = $bsEnd + 1 < $length ? $s[$bsEnd + 1] : '';
                        if ($fullIdx !== -1) {
                            array_splice($parity['stack'], $fullIdx);
                        } else {
                            $closedOuter = false;
                            if ($bsEnd + 1 >= $length || isset(self::AFTER_STRING_CLOSING_CHARS[$afterChar])) {
                                $rawBs = $fullKey - 1;
                                for ($stackIdx = count($parity['stack']) - 1; $stackIdx >= 0; $stackIdx--) {
                                    [$fq, $openK] = $parity['stack'][$stackIdx];
                                    if ($fq === $q && $openK >= 2) {
                                        $qBs = $openK - 1;
                                        if ($rawBs >= $qBs && (($rawBs - $qBs) % (2 * $openK)) === 0) {
                                            array_splice($parity['stack'], $stackIdx);
                                            $closedOuter = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            if (!$closedOuter && !($q === '\'' && self::isEnglishApostropheAt($s, $idx - 1, $bsEnd, false))) {
                                $parity['stack'][] = [$q, $fullKey];
                            }
                        }
                    }
                    $parity['cursor'] = $bsEnd + 1;
                    continue;
                }
                $parity['cursor'] = $bsEnd;
                continue;
            }

            if ($ch === '"' || $ch === '\'') {
                if (!($ch === '\'' && self::isEnglishApostropheAt($s, $idx - 1, $idx, self::parityIsOpen($parity['stack'], '\'', $origSpanLen)))) {
                    self::parityToggle($parity['stack'], $ch, $origSpanLen);
                }
            }
            $parity['cursor']++;
        }
    }

    /**
     * Strict RFC 9110 challenge parameter guard restricted ONLY to basic and bearer.
     *
     * @param array{text:string, starts:list<int>, ends:list<int>}  $view
     * @param array{stack:list<array{0:string, 1:int}>, cursor:int} $parity
     */
    private static function isRfc9110ChallengeParamAt(
        string $scheme,
        array $view,
        int $tokStart,
        int $coreEnd,
        int $tokEnd,
        array $parity
    ): bool {
        if ($scheme !== 'basic' && $scheme !== 'bearer') {
            return false;
        }

        $s = $view['text'];
        $os = $view['starts'];
        $oe = $view['ends'];
        $length = strlen($s);

        $limit = min($coreEnd, $tokStart + self::MAX_CHALLENGE_PARAM_LEN + 1);
        $eqIdx = -1;
        for ($p = $tokStart; $p < $limit; $p++) {
            if ($s[$p] === '=') {
                $eqIdx = $p;
                break;
            }
        }
        if ($eqIdx <= $tokStart) {
            return false;
        }
        if ($eqIdx + 1 < $length && $s[$eqIdx + 1] === '=') {
            return false;
        }
        $paramName = strtolower(substr($s, $tokStart, $eqIdx - $tokStart));
        if (!isset(self::CHALLENGE_PARAM_NAMES[$paramName])) {
            return false;
        }

        // Unquoted challenge parameter value: MUST be strictly RFC 9110 section 5.6.2 tchar
        if ($eqIdx + 1 < $coreEnd) {
            if ($coreEnd !== $tokEnd) {
                return false;
            }
            $valLen = $coreEnd - ($eqIdx + 1);
            if ($valLen <= 0 || $valLen > self::MAX_CHALLENGE_VALUE_LEN) {
                return false;
            }
            $dots = 0;
            for ($k = $eqIdx + 1; $k < $coreEnd; $k++) {
                $chVal = $s[$k];
                if ($chVal === '.') {
                    $dots++;
                    if ($dots >= 2) {
                        return false;
                    }
                    continue;
                }
                if (!self::isRfc9110Tchar($chVal)) {
                    return false;
                }
            }

            return true;
        }

        if ($coreEnd >= $length) {
            return false;
        }
        $ch = $s[$coreEnd];
        $escapedQuote = false;
        $escBsCount = 0;
        $openKey = 0;
        $singleEscKey = 0;
        $quoteChar = '';
        $valStart = -1;

        if ($ch === '\\') {
            $bsLimit = min($length, $coreEnd + 32);
            $bsEnd = $coreEnd + 1;
            while ($bsEnd < $bsLimit && $s[$bsEnd] === '\\') {
                $bsEnd++;
            }
            $escBsCount = $bsEnd - $coreEnd;
            if (($escBsCount & 1) === 1 && $bsEnd < $length && ($s[$bsEnd] === '"' || $s[$bsEnd] === '\'')) {
                $quoteChar = $s[$bsEnd];
                $escapedQuote = true;
                $openKey = $oe[$bsEnd] - $os[$coreEnd];
                $singleEscKey = $oe[$bsEnd] - $os[$bsEnd - 1];
                if (self::parityIsOpen($parity['stack'], $quoteChar, $openKey)) {
                    return false;
                }
                $valStart = $bsEnd + 1;
            } else {
                return false;
            }
        } elseif ($ch === '"' || $ch === '\'') {
            $quoteChar = $ch;
            $openKey = $oe[$coreEnd] - $os[$coreEnd];
            if (self::parityIsOpen($parity['stack'], $quoteChar, $openKey)) {
                return false;
            }
            $valStart = $coreEnd + 1;
        } else {
            return false;
        }

        if ($valStart >= $length || isset(self::CHALLENGE_VALUE_BAD_START[$s[$valStart]])) {
            return false;
        }

        $scanLimit = min($length, $valStart + self::MAX_CHALLENGE_VALUE_LEN);
        $p = $valStart;
        $foundClose = -1;
        $afterClose = -1;

        while ($p < $scanLimit) {
            $c = $s[$p];
            $code = ord($c);
            if ($code <= 0x1F || $code >= 0x7F || $c === '{' || $c === '}' || $c === '[' || $c === ']') {
                return false;
            }
            if ($escapedQuote) {
                if ($c === $quoteChar) {
                    return false;
                }
                if ($c === '\\') {
                    $rLimit = min($length, $p + 32);
                    $rEnd = $p + 1;
                    while ($rEnd < $rLimit && $s[$rEnd] === '\\') {
                        $rEnd++;
                    }
                    $rLen = $rEnd - $p;
                    if ($rEnd < $length && $s[$rEnd] === $quoteChar) {
                        if (($rLen & 1) === 0) {
                            return false;
                        }
                        $candFullKey = $oe[$rEnd] - $os[$p];
                        $candSingleKey = $oe[$rEnd] - $os[$rEnd - 1];
                        if ($escBsCount === 1 && $rLen >= 1 && $candSingleKey === $singleEscKey) {
                            $foundClose = $p;
                            $afterClose = $rEnd + 1;
                            break;
                        }
                        if ($rLen === $escBsCount && $candFullKey === $openKey) {
                            $foundClose = $p;
                            $afterClose = $rEnd + 1;
                            break;
                        }
                        if ($rLen < $escBsCount) {
                            return false;
                        }
                        $p = $rEnd + 1;
                        continue;
                    }
                    $p = $rEnd + ((($rLen & 1) === 1 && $rEnd < $length) ? 1 : 0);
                    continue;
                }
            } elseif ($openKey >= 2) {
                if ($c === $quoteChar) {
                    $closeKey = $oe[$p] - $os[$p];
                    if ($closeKey === $openKey || ($closeKey > $openKey && (($closeKey - $openKey) & 1) === 0)) {
                        $foundClose = $p;
                        $afterClose = $p + 1;
                        break;
                    }

                    return false;
                }
                if ($c === '\\') {
                    if ($p + 1 < $length) {
                        $p += 2;
                        continue;
                    }

                    return false;
                }
            } else {
                if ($c === '\\') {
                    if ($p + 1 < $length) {
                        $p += 2;
                        continue;
                    }

                    return false;
                }
                if ($c === $quoteChar) {
                    $closeKey = $oe[$p] - $os[$p];
                    if ($closeKey !== $openKey) {
                        return false;
                    }
                    $foundClose = $p;
                    $afterClose = $p + 1;
                    break;
                }
            }
            $p++;
        }

        if ($foundClose <= $valStart) {
            return false;
        }
        if ($afterClose < $length && !isset(self::CHALLENGE_AFTER_CLOSE_OK[$s[$afterClose]])) {
            if (!(($escapedQuote || $openKey >= 2) && $s[$afterClose] === '\\')) {
                return false;
            }
        }

        return true;
    }

    /**
     * Scan HMAC-SHA256, Bearer, Basic, and Token credentials in strictly linear O(N) time.
     *
     * @param array{text:string, starts:list<int>, ends:list<int>} $view
     * @param list<array{0:int, 1:int}>                           $outSpans
     */
    private static function collectAuthSchemeSpans(array $view, string $rawText, array &$outSpans): void
    {
        $s = $view['text'];
        if (strpbrk($s, " +:\t\n\r\x0B\x0C") === false) {
            return;
        }

        $os = $view['starts'];
        $oe = $view['ends'];
        $length = strlen($s);
        $redactedLen = strlen(self::REDACTED);
        $i = 0;

        $parity = ['stack' => [], 'cursor' => 0];

        $cachedRunStart = -1;
        $cachedRunEnd = -1;
        $cachedCoreEnd = -1;
        $cachedBasicLastBad = -2;
        $cachedBasicCheckedFrom = -1;

        while ($i < $length) {
            $c0 = $s[$i];
            if (
                $c0 !== 'h' && $c0 !== 'H'
                && $c0 !== 'b' && $c0 !== 'B'
                && $c0 !== 't' && $c0 !== 'T'
            ) {
                $i++;
                continue;
            }
            if (!self::hasLeftBoundary($s, $os, $oe, $i, false)) {
                $i++;
                continue;
            }

            $matched = self::matchAuthSchemeAt($s, $i);
            if ($matched === null) {
                $i++;
                continue;
            }
            [$scheme, $schemeLen] = $matched;

            $wsStart = $i + $schemeLen;
            $wsEnd = $wsStart;
            $sawColon = false;
            while ($wsEnd < $length) {
                $chSep = $s[$wsEnd];
                if (isset(self::AUTH_SEPARATORS[$chSep])) {
                    $wsEnd++;
                } elseif ($chSep === ':' && !$sawColon) {
                    $sawColon = true;
                    $wsEnd++;
                } else {
                    break;
                }
            }

            if ($wsEnd === $wsStart || $wsEnd >= $length) {
                $i = max($wsEnd, $i + 1);
                continue;
            }

            $quoted = ($s[$wsEnd] === '"' || $s[$wsEnd] === '\'');
            $innerStart = $quoted ? $wsEnd + 1 : $wsEnd;
            if ($innerStart >= $length) {
                $i = max($wsEnd, $i + 1);
                continue;
            }

            if (self::isAdjacentAuthScheme($s, $innerStart, $length)) {
                $i = $innerStart;
                continue;
            }

            if (!$quoted && $cachedRunStart <= $innerStart && $innerStart < $cachedRunEnd) {
                $tokEnd = $cachedRunEnd;
                $coreEnd = $cachedCoreEnd;
            } else {
                $tokEnd = $innerStart;
                while ($tokEnd < $length) {
                    if ($quoted && $s[$tokEnd] === $s[$wsEnd]) {
                        break;
                    }
                    if (
                        $tokEnd + $redactedLen <= $length
                        && substr_compare($s, self::REDACTED, $tokEnd, $redactedLen) === 0
                    ) {
                        $tokEnd += $redactedLen;
                    } elseif (self::isCredentialBodyChar($s[$tokEnd])) {
                        $tokEnd++;
                    } elseif ($s[$tokEnd] === '\\' && $tokEnd + 1 < $length && $s[$tokEnd + 1] === '/') {
                        $tokEnd += 2;
                    } else {
                        break;
                    }
                }

                $coreEnd = $tokEnd;
                if (
                    $quoted
                    || $tokEnd === $length
                    || self::isAsciiWhitespace($s[$tokEnd])
                    || isset(self::CREDENTIAL_DELIMITERS[$s[$tokEnd]])
                ) {
                    while ($coreEnd > $innerStart && $s[$coreEnd - 1] === '.') {
                        $coreEnd--;
                    }
                }

                if (!$quoted) {
                    $cachedRunStart = $innerStart;
                    $cachedRunEnd = $tokEnd;
                    $cachedCoreEnd = $coreEnd;
                    $cachedBasicLastBad = -2;
                    $cachedBasicCheckedFrom = $coreEnd;
                }
            }

            if ($coreEnd > $innerStart) {
                if (!$quoted) {
                    self::parityAdvanceTo($parity, $view, $rawText, $i);
                    if (self::isRfc9110ChallengeParamAt($scheme, $view, $innerStart, $coreEnd, $tokEnd, $parity)) {
                        $i = max($wsEnd, $i + 1);
                        continue;
                    }
                }

                if ($scheme === 'basic') {
                    if (!$quoted) {
                        if ($cachedBasicLastBad === -2) {
                            $foundBad = -1;
                            for ($idx = $coreEnd - 1; $idx >= $innerStart; $idx--) {
                                if (!self::isBasicTokenChar($s[$idx])) {
                                    $foundBad = $idx;
                                    break;
                                }
                            }
                            $cachedBasicLastBad = $foundBad;
                            $cachedBasicCheckedFrom = $foundBad === -1 ? $innerStart : $foundBad;
                        } elseif ($cachedBasicLastBad === -1 && $innerStart < $cachedBasicCheckedFrom) {
                            for ($idx = $cachedBasicCheckedFrom - 1; $idx >= $innerStart; $idx--) {
                                if (!self::isBasicTokenChar($s[$idx])) {
                                    $cachedBasicLastBad = $idx;
                                    break;
                                }
                            }
                            $cachedBasicCheckedFrom = $innerStart;
                        }
                        if ($cachedBasicLastBad >= $innerStart) {
                            $i = max($wsEnd, $i + 1);
                            continue;
                        }
                    }
                    $shouldRedact = self::looksLikeBasicToken(substr($s, $innerStart, $coreEnd - $innerStart));
                } elseif ($scheme === 'hmac') {
                    $token = substr($s, $innerStart, $coreEnd - $innerStart);
                    $shouldRedact = !self::isRedactedPlaceholderToken($token)
                        && !self::isAuthProseWord($token)
                        && (str_contains($token, ':') || strlen($token) >= 6);
                } else {
                    $shouldRedact = self::looksLikeTokenCredential(substr($s, $innerStart, $coreEnd - $innerStart));
                }

                if ($shouldRedact) {
                    $outSpans[] = [$os[$innerStart], $oe[$coreEnd - 1]];
                    $i = ($quoted && $tokEnd < $length && $s[$tokEnd] === $s[$wsEnd]) ? $tokEnd + 1 : $tokEnd;
                    continue;
                }
            }

            $i = $quoted ? $innerStart : max($wsEnd, $i + 1);
        }
    }

    /**
     * Scan v1=<16+ hex> (including webhook_v1=, JSON "v1": "...", and quoted/truncated v1=) in O(N).
     *
     * @param array{text:string, starts:list<int>, ends:list<int>} $view
     * @param list<array{0:int, 1:int}>                           $outSpans
     */
    private static function collectV1HexSpans(array $view, array &$outSpans): void
    {
        $s = $view['text'];
        $length = strlen($s);
        if ($length < 19 || !str_contains($s, '1')) {
            return;
        }
        $os = $view['starts'];
        $oe = $view['ends'];

        $i = 0;
        while ($i <= $length - 3) {
            $c0 = $s[$i];
            if (($c0 !== 'v' && $c0 !== 'V') || $s[$i + 1] !== '1') {
                $i++;
                continue;
            }
            if (!self::hasLeftBoundary($s, $os, $oe, $i, true)) {
                $i++;
                continue;
            }
            $p = $i + 2;
            if ($i > 0 && ($s[$i - 1] === '"' || $s[$i - 1] === '\'') && $p < $length && $s[$p] === $s[$i - 1]) {
                $p++;
            }
            while ($p < $length && isset(self::V1_WHITESPACE[$s[$p]])) {
                $p++;
            }
            if ($p >= $length || ($s[$p] !== '=' && $s[$p] !== ':')) {
                $i += 2;
                continue;
            }
            $p++;
            while ($p < $length && isset(self::V1_WHITESPACE[$s[$p]])) {
                $p++;
            }
            $quoted = ($p < $length && ($s[$p] === '"' || $s[$p] === '\''));
            $quoteChar = $quoted ? $s[$p] : '';
            if ($quoted) {
                $p++;
            }
            $hexStart = $p;
            while ($p < $length && self::isHexByte(ord($s[$p]))) {
                $p++;
            }
            $hexLen = $p - $hexStart;
            $rightOk = ($p === $length)
                || ($quoted && $s[$p] === $quoteChar)
                || !self::isAsciiAlnum($s[$p]);
            if ($hexLen >= 64 || ($hexLen >= 16 && $rightOk)) {
                $outSpans[] = [$os[$hexStart], $oe[$p - 1]];
                $i = ($quoted && $p < $length && $s[$p] === $quoteChar) ? $p + 1 : $p;
            } else {
                $i = $quoted ? $hexStart : max($p, $i + 2);
            }
        }
    }

    /**
     * Scan Paymos credential prefixes including #, !, @, $, and literal %XX in O(N) time.
     *
     * @param array{text:string, starts:list<int>, ends:list<int>} $view
     * @param list<array{0:int, 1:int}>                           $outSpans
     */
    private static function collectCredentialPrefixSpans(array $view, array &$outSpans): void
    {
        $s = $view['text'];
        $length = strlen($s);
        if ($length < 5 || !str_contains($s, '_')) {
            return;
        }
        $os = $view['starts'];
        $oe = $view['ends'];

        $i = 0;
        while ($i < $length) {
            $c0 = $s[$i];
            if (
                $c0 !== 'p' && $c0 !== 'P'
                && $c0 !== 'r' && $c0 !== 'R'
                && $c0 !== 's' && $c0 !== 'S'
                && $c0 !== 'w' && $c0 !== 'W'
            ) {
                $i++;
                continue;
            }
            if (!self::hasLeftBoundary($s, $os, $oe, $i, true)) {
                $i++;
                continue;
            }
            $matchedPrefix = self::matchPrefixAt($s, $i);
            if ($matchedPrefix === null) {
                $i++;
                continue;
            }

            $bodyStart = $i + strlen($matchedPrefix);
            $bodyEnd = $bodyStart;
            while ($bodyEnd < $length) {
                $ch = $s[$bodyEnd];
                if ($ch === '%') {
                    if (self::isValidPercentAt($s, $bodyEnd, $length)) {
                        $decodedByte = (self::hexValue($s[$bodyEnd + 1]) << 4) | self::hexValue($s[$bodyEnd + 2]);
                        if (
                            $decodedByte <= 0x20
                            || $decodedByte === 0x7F
                            || ($decodedByte < 0x80 && isset(self::CREDENTIAL_DELIMITERS[chr($decodedByte)]))
                        ) {
                            break;
                        }
                        $bodyEnd += 3;
                        continue;
                    }
                    $bodyEnd++;
                } elseif (self::isCredentialBodyChar($ch)) {
                    $bodyEnd++;
                } elseif ($ch === '\\' && $bodyEnd + 1 < $length && $s[$bodyEnd + 1] === '/') {
                    $bodyEnd += 2;
                } else {
                    break;
                }
            }

            $coreEnd = $bodyEnd;
            if (
                $bodyEnd > $bodyStart
                && (
                    $bodyEnd === $length
                    || self::isAsciiWhitespace($s[$bodyEnd])
                    || isset(self::CREDENTIAL_DELIMITERS[$s[$bodyEnd]])
                )
            ) {
                $trimmed = $coreEnd;
                while ($trimmed > $bodyStart && $s[$trimmed - 1] === '.') {
                    $trimmed--;
                }
                if ($trimmed > $bodyStart) {
                    $coreEnd = $trimmed;
                }
            }

            if ($coreEnd > $bodyStart) {
                $starsStart = $coreEnd;
                while ($starsStart > $bodyStart && $s[$starsStart - 1] === '*') {
                    $starsStart--;
                }
                if ($starsStart === $bodyStart) {
                    $i = max($bodyEnd, $bodyStart);
                    continue;
                }
                $outSpans[] = [$os[$i], $oe[$coreEnd - 1]];
            }
            $i = max($bodyEnd, $bodyStart);
        }
    }

    /**
     * @param list<array{0:int, 1:int}> $spans
     * @return list<array{0:int, 1:int}>
     */
    private static function mergeSpans(array $spans, int $textLen): array
    {
        $valid = [];
        foreach ($spans as [$start, $end]) {
            if ($start >= 0 && $start < $end && $end <= $textLen) {
                $valid[] = [$start, $end];
            }
        }
        if (count($valid) <= 1) {
            return $valid;
        }
        usort($valid, static fn(array $a, array $b): int => ($a[0] <=> $b[0]) ?: ($a[1] <=> $b[1]));

        $merged = [$valid[0]];
        $count = count($valid);
        for ($i = 1; $i < $count; $i++) {
            [$start, $end] = $valid[$i];
            $lastIdx = count($merged) - 1;
            if ($start <= $merged[$lastIdx][1]) {
                if ($end > $merged[$lastIdx][1]) {
                    $merged[$lastIdx][1] = $end;
                }
            } else {
                $merged[] = [$start, $end];
            }
        }

        return $merged;
    }

    /**
     * @param list<array{0:int, 1:int}> $spans
     */
    private static function applySpans(string $text, array $spans): string
    {
        $merged = self::mergeSpans($spans, strlen($text));
        if ($merged === []) {
            return $text;
        }
        $parts = [];
        $cursor = 0;
        foreach ($merged as [$start, $end]) {
            if ($start > $cursor) {
                $parts[] = substr($text, $cursor, $start - $cursor);
            }
            $parts[] = self::REDACTED;
            $cursor = $end;
        }
        if ($cursor < strlen($text)) {
            $parts[] = substr($text, $cursor);
        }

        return implode('', $parts);
    }

    // -------------------------------------------------------------------------
    // Primitive ASCII / UTF-8 / token helpers
    // -------------------------------------------------------------------------

    private static function isHexByte(int $code): bool
    {
        return ($code >= 0x30 && $code <= 0x39)
            || ($code >= 0x41 && $code <= 0x46)
            || ($code >= 0x61 && $code <= 0x66);
    }

    private static function hexValue(string $ch): int
    {
        $code = ord($ch);
        if ($code >= 0x30 && $code <= 0x39) {
            return $code - 0x30;
        }
        if ($code >= 0x41 && $code <= 0x46) {
            return $code - 0x41 + 10;
        }
        if ($code >= 0x61 && $code <= 0x66) {
            return $code - 0x61 + 10;
        }

        return -1;
    }

    private static function isAsciiAlpha(string $ch): bool
    {
        $code = ord($ch);

        return ($code >= 0x41 && $code <= 0x5A) || ($code >= 0x61 && $code <= 0x7A);
    }

    private static function isAsciiAlnum(string $ch): bool
    {
        $code = ord($ch);

        return ($code >= 0x30 && $code <= 0x39)
            || ($code >= 0x41 && $code <= 0x5A)
            || ($code >= 0x61 && $code <= 0x7A);
    }

    private static function isAsciiLower(string $ch): bool
    {
        $code = ord($ch);

        return $code >= 0x61 && $code <= 0x7A;
    }

    private static function isAsciiUpper(string $ch): bool
    {
        $code = ord($ch);

        return $code >= 0x41 && $code <= 0x5A;
    }

    private static function isAsciiDigit(string $ch): bool
    {
        $code = ord($ch);

        return $code >= 0x30 && $code <= 0x39;
    }

    private static function isAsciiWhitespace(string $ch): bool
    {
        return $ch === ' ' || $ch === "\t" || $ch === "\n" || $ch === "\r" || $ch === "\x0B" || $ch === "\x0C";
    }

    private static function isRfc9110Tchar(string $ch): bool
    {
        return self::isAsciiAlnum($ch) || isset(self::RFC9110_TCHAR_EXTRA[$ch]);
    }

    private static function isPrintableAsciiOnly(string $value): bool
    {
        $len = strlen($value);
        for ($i = 0; $i < $len; $i++) {
            $code = ord($value[$i]);
            if ($code < 0x21 || $code > 0x7E) {
                return false;
            }
        }

        return true;
    }

    private static function startsWithAsciiCi(string $text, int $offset, string $targetLower): bool
    {
        $tLen = strlen($targetLower);
        if ($offset < 0 || $offset + $tLen > strlen($text)) {
            return false;
        }
        for ($k = 0; $k < $tLen; $k++) {
            $c = ord($text[$offset + $k]);
            if ($c >= 0x41 && $c <= 0x5A) {
                $c += 0x20;
            }
            if ($c !== ord($targetLower[$k])) {
                return false;
            }
        }

        return true;
    }

    private static function isValidPercentAt(string $s, int $i, int $length): bool
    {
        return $i + 2 < $length
            && $s[$i] === '%'
            && self::isHexByte(ord($s[$i + 1]))
            && self::isHexByte(ord($s[$i + 2]));
    }

    private static function isNHexAt(string $s, int $start, int $count, int $length): bool
    {
        if ($start + $count > $length) {
            return false;
        }
        for ($k = $start; $k < $start + $count; $k++) {
            if (!self::isHexByte(ord($s[$k]))) {
                return false;
            }
        }

        return true;
    }

    private static function isCredentialBodyChar(string $ch): bool
    {
        $code = ord($ch);
        if ($code <= 0x20 || $code >= 0x7F) {
            return false;
        }

        return !isset(self::CREDENTIAL_DELIMITERS[$ch]);
    }

    private static function isBasicTokenChar(string $ch): bool
    {
        return self::isAsciiAlnum($ch)
            || $ch === '+' || $ch === '/' || $ch === '=' || $ch === ':' || $ch === '-' || $ch === '_';
    }

    private static function matchPrefixAt(string $text, int $offset): ?string
    {
        if ($offset + 4 > strlen($text)) {
            return null;
        }
        $c0 = $text[$offset];
        if ($c0 === 'p' || $c0 === 'P') {
            if (self::startsWithAsciiCi($text, $offset, 'pk_live_')) {
                return 'pk_live_';
            }
            if (self::startsWithAsciiCi($text, $offset, 'pk_test_')) {
                return 'pk_test_';
            }

            return null;
        }
        if ($c0 === 'r' || $c0 === 'R') {
            if (self::startsWithAsciiCi($text, $offset, 'rk_live_')) {
                return 'rk_live_';
            }
            if (self::startsWithAsciiCi($text, $offset, 'rk_test_')) {
                return 'rk_test_';
            }
            if (self::startsWithAsciiCi($text, $offset, 'rs_live_')) {
                return 'rs_live_';
            }
            if (self::startsWithAsciiCi($text, $offset, 'rs_test_')) {
                return 'rs_test_';
            }

            return null;
        }
        if ($c0 === 's' || $c0 === 'S') {
            if (self::startsWithAsciiCi($text, $offset, 'sk_live_')) {
                return 'sk_live_';
            }
            if (self::startsWithAsciiCi($text, $offset, 'sk_test_')) {
                return 'sk_test_';
            }

            return null;
        }
        if ($c0 === 'w' || $c0 === 'W') {
            if (self::startsWithAsciiCi($text, $offset, 'whsec_')) {
                return 'whsec_';
            }
            if (self::startsWithAsciiCi($text, $offset, 'wgt_')) {
                return 'wgt_';
            }

            return null;
        }

        return null;
    }

    /**
     * @return array{0:string, 1:int}|null
     */
    private static function matchAuthSchemeAt(string $s, int $offset): ?array
    {
        if ($offset + 5 > strlen($s)) {
            return null;
        }
        $c0 = $s[$offset];
        if ($c0 === 'b' || $c0 === 'B') {
            if (self::startsWithAsciiCi($s, $offset, 'bearer')) {
                return ['bearer', 6];
            }
            if (self::startsWithAsciiCi($s, $offset, 'basic')) {
                return ['basic', 5];
            }

            return null;
        }
        if ($c0 === 't' || $c0 === 'T') {
            if (self::startsWithAsciiCi($s, $offset, 'token')) {
                return ['token', 5];
            }

            return null;
        }
        if ($c0 === 'h' || $c0 === 'H') {
            if (self::startsWithAsciiCi($s, $offset, 'hmac-sha256')) {
                return ['hmac', 11];
            }

            return null;
        }

        return null;
    }

    private static function isAdjacentAuthScheme(string $s, int $pos, int $length): bool
    {
        $matched = self::matchAuthSchemeAt($s, $pos);
        if ($matched === null) {
            return false;
        }
        $after = $pos + $matched[1];
        if ($after >= $length) {
            return true;
        }
        $ch = $s[$after];

        return isset(self::AUTH_SEPARATORS[$ch]) || $ch === ':' || !self::isCredentialBodyChar($ch);
    }

    private static function isRedactedPlaceholderToken(string $token): bool
    {
        return $token === self::REDACTED || $token === (self::REDACTED . '.');
    }

    private static function isAuthProseWord(string $token): bool
    {
        $len = strlen($token);
        if ($len === 0) {
            return false;
        }
        $allLower = true;
        $allUpper = true;
        $isTitle = self::isAsciiUpper($token[0]);
        for ($i = 0; $i < $len; $i++) {
            $ch = $token[$i];
            if (self::isAsciiLower($ch)) {
                $allUpper = false;
            } elseif (self::isAsciiUpper($ch)) {
                $allLower = false;
                if ($i > 0) {
                    $isTitle = false;
                }
            } else {
                return false;
            }
        }
        if ($allLower || $allUpper || $isTitle) {
            return isset(self::AUTH_PROSE_STOPWORDS[strtolower($token)]);
        }

        return false;
    }

    private static function looksLikeTokenCredential(string $token): bool
    {
        $len = strlen($token);
        if ($len < 4 || self::isRedactedPlaceholderToken($token) || self::isAuthProseWord($token)) {
            return false;
        }
        if ($len >= 6) {
            return true;
        }
        for ($i = 0; $i < $len; $i++) {
            if (!self::isAsciiLower($token[$i])) {
                return true;
            }
        }

        return false;
    }

    private static function looksLikeBasicToken(string $token): bool
    {
        $len = strlen($token);
        if ($len < 4 || self::isRedactedPlaceholderToken($token) || self::isAuthProseWord($token)) {
            return false;
        }
        $hasUpper = false;
        $hasLower = false;
        $hasSpecial = false;
        for ($i = 0; $i < $len; $i++) {
            $ch = $token[$i];
            if (self::isAsciiUpper($ch)) {
                $hasUpper = true;
            } elseif (self::isAsciiLower($ch)) {
                $hasLower = true;
            } elseif (self::isAsciiDigit($ch) || $ch === '+' || $ch === '/' || $ch === '=' || $ch === ':' || $ch === '-' || $ch === '_') {
                $hasSpecial = true;
            } else {
                return false;
            }
        }
        if ($len >= 8) {
            return true;
        }

        return ($hasUpper && $hasLower) || $hasSpecial;
    }

    private static function encodeCodePoint(int $cp): string
    {
        if ($cp < 0 || $cp > 0x10FFFF || ($cp >= 0xD800 && $cp <= 0xDFFF)) {
            return "\xEF\xBF\xBD";
        }
        if ($cp < 0x80) {
            return chr($cp);
        }
        if ($cp < 0x800) {
            return chr(0xC0 | ($cp >> 6)) . chr(0x80 | ($cp & 0x3F));
        }
        if ($cp < 0x10000) {
            return chr(0xE0 | ($cp >> 12))
                . chr(0x80 | (($cp >> 6) & 0x3F))
                . chr(0x80 | ($cp & 0x3F));
        }

        return chr(0xF0 | ($cp >> 18))
            . chr(0x80 | (($cp >> 12) & 0x3F))
            . chr(0x80 | (($cp >> 6) & 0x3F))
            . chr(0x80 | ($cp & 0x3F));
    }

    /**
     * @return array{0:int, 1:int}
     */
    private static function decodeUtf8At(string $text, int $i, int $length): array
    {
        $b0 = ord($text[$i]);
        if ($b0 < 0x80) {
            return [$b0, 1];
        }
        if ($b0 >= 0xC2 && $b0 <= 0xDF && $i + 1 < $length) {
            $b1 = ord($text[$i + 1]);
            if (($b1 & 0xC0) === 0x80) {
                return [(($b0 & 0x1F) << 6) | ($b1 & 0x3F), 2];
            }

            return [-1, 1];
        }
        if ($b0 >= 0xE0 && $b0 <= 0xEF && $i + 2 < $length) {
            $b1 = ord($text[$i + 1]);
            $b2 = ord($text[$i + 2]);
            if (($b1 & 0xC0) === 0x80 && ($b2 & 0xC0) === 0x80) {
                $cp = (($b0 & 0x0F) << 12) | (($b1 & 0x3F) << 6) | ($b2 & 0x3F);
                if ($cp >= 0x800 && ($cp < 0xD800 || $cp > 0xDFFF)) {
                    return [$cp, 3];
                }
            }

            return [-1, 1];
        }
        if ($b0 >= 0xF0 && $b0 <= 0xF4 && $i + 3 < $length) {
            $b1 = ord($text[$i + 1]);
            $b2 = ord($text[$i + 2]);
            $b3 = ord($text[$i + 3]);
            if (($b1 & 0xC0) === 0x80 && ($b2 & 0xC0) === 0x80 && ($b3 & 0xC0) === 0x80) {
                $cp = (($b0 & 0x07) << 18) | (($b1 & 0x3F) << 12) | (($b2 & 0x3F) << 6) | ($b3 & 0x3F);
                if ($cp >= 0x10000 && $cp <= 0x10FFFF) {
                    return [$cp, 4];
                }
            }

            return [-1, 1];
        }

        return [-1, 1];
    }

    /**
     * Preserve valid UTF-8 and raw 8-bit C1 ANSI sequence bytes (0x90/0x98/0x9B/0x9C/0x9D/0x9E/0x9F)
     * while replacing other invalid bytes with U+FFFD.
     */
    private static function sanitizeUtf8OrC1Bytes(string $rawBytes): string
    {
        if (preg_match('//u', $rawBytes) === 1) {
            return $rawBytes;
        }
        $len = strlen($rawBytes);
        $out = '';
        $i = 0;
        while ($i < $len) {
            [$cp, $seqLen] = self::decodeUtf8At($rawBytes, $i, $len);
            if ($cp < 0) {
                $b = ord($rawBytes[$i]);
                if ($b === 0x9B || $b === 0x9C || isset(self::C1_CONTROL_STRING_INTRODUCERS[$b])) {
                    $out .= self::encodeCodePoint($b);
                } else {
                    $out .= "\xEF\xBF\xBD";
                }
                $i++;
            } else {
                $out .= substr($rawBytes, $i, $seqLen);
                $i += $seqLen;
            }
        }

        return $out;
    }
}
