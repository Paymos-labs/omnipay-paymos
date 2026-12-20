<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Support;

use InvalidArgumentException;

/**
 * Canonical Paymos Merchant API v1 HMAC-SHA256 request signer, origin lock,
 * testMode parity validator, and 6-pass percent-decoded route/role/env guard.
 *
 * Wire contract on https://api.paymos.io:
 *   Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}
 *   X-Request-Timestamp: {unix_seconds}
 *
 * Canonical 5-line string:
 *   {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_hash}
 *
 * Empty body hashes to "" (NEVER sha256("") = e3b0c442...).
 */
final class Signer
{
    private const ASCII_METHOD_RE = '/\A[A-Za-z]{3,16}\z/';
    private const CANONICAL_POSITIVE_INT_RE = '/\A[1-9][0-9]*\z/';
    private const PRINTABLE_ASCII_PATH_RE = '/\A\/[\x21-\x7E]*\z/';
    private const BAD_PERCENT_ESCAPE_RE = '/%(?![0-9A-Fa-f]{2})/';
    private const ENCODED_FORBIDDEN_PATH_RE = '/%(?:2e|2f|3b|5c|00|0a|0d|3f|23|0[0-9a-f]|1[0-9a-f]|7f)/i';
    private const ENCODED_CONTROL_RE = '/%(?:0[0-9a-f]|1[0-9a-f]|7f)/i';
    private const INVALID_QUERY_RE = '/[\x00-\x1F\x7F-\xFF\s#]/';
    private const LOOPBACK_HTTP_RE = '/\Ahttp:\/\/(127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})\/?\z/';

    /**
     * Validate and normalize the Paymos API origin.
     *
     * Strictly locked to https://api.paymos.io for both Production and Sandbox.
     * Loopback HTTP (http://127.0.0.1:<port>, http://localhost:<port>, http://[::1]:<port>)
     * is permitted ONLY when $allowLoopbackHttp is strict bool true. Rejects octal/hex/int
     * IPv4, IPv4-mapped IPv6, userinfo, non-canonical ports, and non-empty paths.
     *
     * @throws InvalidArgumentException
     */
    public static function validateApiBaseUrl(
        string $baseUrl = Catalog::API_BASE_URL,
        mixed $allowLoopbackHttp = false
    ): string {
        if (!is_bool($allowLoopbackHttp)) {
            throw new InvalidArgumentException('allowLoopbackHttp must be a strict boolean.');
        }
        if ($baseUrl === '' || strlen($baseUrl) > Catalog::MAX_URL_LENGTH) {
            throw new InvalidArgumentException('Paymos API baseUrl must be https://api.paymos.io.');
        }
        if (
            preg_match('/\A[\x00-\x7F]*\z/', $baseUrl) !== 1
            || $baseUrl !== trim($baseUrl)
            || Redactor::containsControlChar($baseUrl)
        ) {
            throw new InvalidArgumentException('Paymos API baseUrl must be printable ASCII without whitespace or controls.');
        }
        if (strpbrk($baseUrl, "?#\\@;") !== false) {
            throw new InvalidArgumentException(
                'Paymos API baseUrl must not contain userinfo, query, fragment, matrix params, or backslashes.'
            );
        }

        if ($baseUrl === Catalog::API_BASE_URL || $baseUrl === (Catalog::API_BASE_URL . '/')) {
            return Catalog::API_BASE_URL;
        }

        if ($allowLoopbackHttp === true && preg_match(self::LOOPBACK_HTTP_RE, $baseUrl, $matches) === 1) {
            $host = $matches[1];
            $port = (int) $matches[2];
            if ($port >= 1 && $port <= 65535) {
                $parsed = parse_url($baseUrl);
                if (
                    is_array($parsed)
                    && ($parsed['scheme'] ?? '') === 'http'
                    && !isset($parsed['user'], $parsed['pass'], $parsed['query'], $parsed['fragment'])
                    && (!isset($parsed['path']) || $parsed['path'] === '' || $parsed['path'] === '/')
                    && (int) ($parsed['port'] ?? 0) === $port
                ) {
                    return 'http://' . $host . ':' . $port;
                }
            }
        }

        throw new InvalidArgumentException(
            'Untrusted Paymos API baseUrl rejected: requests are strictly locked to https://api.paymos.io '
            . '(loopback HTTP requires explicit boolean allowLoopbackHttp=true).'
        );
    }

    /**
     * Iteratively percent-decode a string up to $maxPasses (default 6) rounds.
     *
     * @return array{passes:list<string>, exceeded:bool}
     * @throws InvalidArgumentException
     */
    public static function inspectMultiPassPercent(
        string $value,
        int $maxPasses = Redactor::MAX_DECODE_PASSES
    ): array {
        if (preg_match('//u', $value) !== 1) {
            throw new InvalidArgumentException('Value must be valid UTF-8.');
        }

        $passes = [$value];
        if (!str_contains($value, '%')) {
            return ['passes' => $passes, 'exceeded' => false];
        }

        $current = $value;
        for ($pass = 0; $pass < $maxPasses; $pass++) {
            if (preg_match(self::BAD_PERCENT_ESCAPE_RE, $current) === 1) {
                throw new InvalidArgumentException('Malformed percent-encoding sequence.');
            }
            $decoded = rawurldecode($current);
            if (preg_match('//u', $decoded) !== 1) {
                throw new InvalidArgumentException('Invalid UTF-8 sequence in percent-encoding.');
            }
            if ($decoded === $current) {
                return ['passes' => $passes, 'exceeded' => false];
            }
            $passes[] = $decoded;
            $current = $decoded;
        }

        if (str_contains($current, '%')) {
            if (preg_match(self::BAD_PERCENT_ESCAPE_RE, $current) === 1) {
                throw new InvalidArgumentException('Malformed percent-encoding sequence.');
            }
            $probe = rawurldecode($current);
            if (preg_match('//u', $probe) !== 1) {
                throw new InvalidArgumentException('Invalid UTF-8 sequence in percent-encoding.');
            }
            if ($probe !== $current) {
                return ['passes' => $passes, 'exceeded' => true];
            }
        }

        return ['passes' => $passes, 'exceeded' => false];
    }

    /**
     * Validate a Paymos API request path against traversal, matrix params (';'), '//',
     * backslashes, controls, foreign anchored prefixes, and >6-pass percent-encoding.
     *
     * @throws InvalidArgumentException
     */
    public static function validateApiPath(string $path): string
    {
        if (
            $path === ''
            || strlen($path) > Catalog::MAX_URL_LENGTH
            || preg_match(self::PRINTABLE_ASCII_PATH_RE, $path) !== 1
            || str_contains($path, '//')
            || strpbrk($path, "?#\\;") !== false
            || preg_match(self::BAD_PERCENT_ESCAPE_RE, $path) === 1
            || preg_match(self::ENCODED_FORBIDDEN_PATH_RE, $path) === 1
        ) {
            throw new InvalidArgumentException(
                'Request path must start with "/" and contain printable ASCII without duplicate slashes, '
                . 'dot traversal, matrix parameters (";"), backslashes, "?", "#", whitespace, or encoded controls.'
            );
        }

        foreach (explode('/', $path) as $segment) {
            if ($segment === '.' || $segment === '..') {
                throw new InvalidArgumentException('Request path must not contain dot traversal segments.');
            }
            $inspection = self::inspectMultiPassPercent($segment);
            if ($inspection['exceeded']) {
                throw new InvalidArgumentException('Request path contains excessive nested percent-encoding.');
            }
            foreach ($inspection['passes'] as $decoded) {
                if (
                    $decoded === '.'
                    || $decoded === '..'
                    || strpbrk($decoded, "/\\?#;") !== false
                    || Redactor::containsControlChar($decoded)
                ) {
                    throw new InvalidArgumentException('Request path contains disallowed percent-encoded characters.');
                }
                if (Redactor::containsAnchoredSecretPrefix($decoded)) {
                    throw new InvalidArgumentException('Request path must not contain Paymos credential prefixes.');
                }
            }
        }

        $fullInspection = self::inspectMultiPassPercent($path);
        if ($fullInspection['exceeded']) {
            throw new InvalidArgumentException('Request path contains excessive nested percent-encoding.');
        }
        foreach ($fullInspection['passes'] as $decodedPath) {
            if (
                str_contains($decodedPath, '//')
                || strpbrk($decodedPath, "\\?#;") !== false
                || Redactor::containsControlChar($decodedPath)
            ) {
                throw new InvalidArgumentException('Request path contains disallowed percent-encoded delimiters.');
            }
            if (Redactor::containsAnchoredSecretPrefix($decodedPath)) {
                throw new InvalidArgumentException('Request path must not contain Paymos credential prefixes.');
            }
            foreach (explode('/', $decodedPath) as $seg) {
                if ($seg === '.' || $seg === '..') {
                    throw new InvalidArgumentException('Request path contains percent-encoded dot traversal.');
                }
            }
        }

        return $path;
    }

    /**
     * RFC 3986 percent-encode a UTF-8 string (leaving only unreserved A-Za-z0-9-._~ unescaped).
     *
     * @throws InvalidArgumentException
     */
    public static function rfc3986Encode(string $value): string
    {
        if (preg_match('//u', $value) !== 1) {
            throw new InvalidArgumentException('URI component must be valid UTF-8.');
        }

        return rawurlencode($value);
    }

    /**
     * Validate and RFC 3986-encode a single non-empty API path segment.
     *
     * @throws InvalidArgumentException
     */
    public static function encodePathSegment(string $segment): string
    {
        $clean = trim($segment);
        if (
            $clean === ''
            || $clean === '.'
            || $clean === '..'
            || strpbrk($clean, "/\\?#;") !== false
            || Redactor::containsControlChar($clean)
        ) {
            throw new InvalidArgumentException('Path segment contains disallowed characters.');
        }
        if (Redactor::containsAnchoredSecretPrefix($clean)) {
            throw new InvalidArgumentException('Path segment must not contain Paymos credentials.');
        }

        return self::rfc3986Encode($clean);
    }

    /**
     * Cross-check Omnipay testMode against API key & secret environment prefixes.
     *
     * - testMode === true  REQUIRES *_test_* key and sk_test_* secret
     * - testMode === false REQUIRES *_live_* key and sk_live_* secret
     *
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}
     * @throws InvalidArgumentException
     */
    public static function validateTestModeParity(bool $testMode, string $apiKey, string $apiSecret): array
    {
        $meta = Redactor::validateCredentialPair($apiKey, $apiSecret);
        $expectedEnv = $testMode ? 'sandbox' : 'live';
        if ($meta['environment'] !== $expectedEnv) {
            throw new InvalidArgumentException(
                $testMode
                    ? 'testMode=true requires Sandbox (*_test_* / sk_test_*) API credentials.'
                    : 'testMode=false requires Production (*_live_* / sk_live_*) API credentials.'
            );
        }

        return $meta;
    }

    /**
     * Compute lowercase hex SHA-256 of exact UTF-8 body bytes, or "" when body is empty.
     *
     * @throws InvalidArgumentException
     */
    public static function sha256BodyHash(?string $body = null): string
    {
        if ($body === null || $body === '') {
            return '';
        }
        if (preg_match('//u', $body) !== 1) {
            throw new InvalidArgumentException('Request body must be valid UTF-8.');
        }

        return hash('sha256', $body);
    }

    /**
     * Build a canonical Paymos query string using RFC 3986 encode-before-sort with leading "?".
     *
     * @param array<string, mixed>|string|null $params
     * @throws InvalidArgumentException
     */
    public static function canonicalizeQuery(array|string|null $params): string
    {
        if ($params === null || $params === '' || $params === []) {
            return '';
        }
        if ($params === '?') {
            throw new InvalidArgumentException('Query string must not be a bare "?".');
        }

        $encodedPairs = [];

        if (is_string($params)) {
            if (preg_match('/\A[\x00-\x7F]*\z/', $params) !== 1 || preg_match(self::INVALID_QUERY_RE, $params) === 1) {
                throw new InvalidArgumentException(
                    'Query string must be printable ASCII without "#", whitespace, or controls.'
                );
            }
            $rawQuery = str_starts_with($params, '?') ? substr($params, 1) : $params;
            if ($rawQuery === '') {
                throw new InvalidArgumentException('Query string must not be a bare "?".');
            }
            if (str_contains($rawQuery, '?')) {
                throw new InvalidArgumentException('Query string must not contain multiple "?" characters.');
            }

            foreach (explode('&', $rawQuery) as $pair) {
                if ($pair === '' || !str_contains($pair, '=')) {
                    throw new InvalidArgumentException('Each query parameter must be formatted as key=value.');
                }
                [$rawKey, $rawVal] = explode('=', $pair, 2);
                if ($rawKey === '' || $rawVal === '') {
                    throw new InvalidArgumentException('Query parameters must have non-empty keys and values.');
                }
                if (
                    preg_match(self::BAD_PERCENT_ESCAPE_RE, $rawKey) === 1
                    || preg_match(self::BAD_PERCENT_ESCAPE_RE, $rawVal) === 1
                    || preg_match(self::ENCODED_CONTROL_RE, $rawKey) === 1
                    || preg_match(self::ENCODED_CONTROL_RE, $rawVal) === 1
                ) {
                    throw new InvalidArgumentException('Query string contains malformed or disallowed percent-encoding.');
                }
                $decKey = rawurldecode($rawKey);
                $decVal = rawurldecode($rawVal);
                if (
                    $decKey === ''
                    || $decVal === ''
                    || preg_match('//u', $decKey) !== 1
                    || preg_match('//u', $decVal) !== 1
                    || Redactor::containsControlChar($decKey)
                    || Redactor::containsControlChar($decVal)
                ) {
                    throw new InvalidArgumentException('Query parameters contain invalid UTF-8 or control characters.');
                }
                self::rejectCredentialPrefixInValue($rawKey, 'Query parameter key');
                self::rejectCredentialPrefixInValue($decKey, 'Query parameter key');
                self::rejectCredentialPrefixInValue($rawVal, 'Query parameter value');
                self::rejectCredentialPrefixInValue($decVal, 'Query parameter value');

                $encodedPairs[] = [
                    self::rfc3986Encode($decKey),
                    self::rfc3986Encode($decVal),
                ];
            }
        } else {
            foreach ($params as $key => $rawValue) {
                if (!is_string($key) || $key === '' || Redactor::containsControlChar($key)) {
                    throw new InvalidArgumentException('Query parameter keys must be non-empty UTF-8 strings without controls.');
                }
                self::rejectCredentialPrefixInValue($key, 'Query parameter key');
                if ($rawValue === null) {
                    continue;
                }
                $encKey = self::rfc3986Encode($key);

                if (is_array($rawValue)) {
                    if ($rawValue === []) {
                        throw new InvalidArgumentException("Query filter \"{$key}\" cannot be empty.");
                    }
                    foreach ($rawValue as $item) {
                        if (is_bool($item) || (!is_string($item) && !is_int($item))) {
                            throw new InvalidArgumentException("Invalid query filter value for \"{$key}\".");
                        }
                        $itemStr = (string) $item;
                        if ($itemStr === '' || Redactor::containsControlChar($itemStr)) {
                            throw new InvalidArgumentException("Invalid query filter value for \"{$key}\".");
                        }
                        self::rejectCredentialPrefixInValue($itemStr, 'Query parameter value');
                        $encodedPairs[] = [$encKey, self::rfc3986Encode($itemStr)];
                    }
                } else {
                    if (is_bool($rawValue) || (!is_string($rawValue) && !is_int($rawValue))) {
                        throw new InvalidArgumentException("Invalid query filter value for \"{$key}\".");
                    }
                    $valStr = (string) $rawValue;
                    if ($valStr === '' || Redactor::containsControlChar($valStr)) {
                        throw new InvalidArgumentException("Invalid query filter value for \"{$key}\".");
                    }
                    self::rejectCredentialPrefixInValue($valStr, 'Query parameter value');
                    $encodedPairs[] = [$encKey, self::rfc3986Encode($valStr)];
                }
            }
        }

        if ($encodedPairs === []) {
            return '';
        }

        usort(
            $encodedPairs,
            static fn(array $a, array $b): int => strcmp($a[0], $b[0]) ?: strcmp($a[1], $b[1])
        );

        $parts = [];
        foreach ($encodedPairs as [$k, $v]) {
            $parts[] = $k . '=' . $v;
        }

        return '?' . implode('&', $parts);
    }

    /**
     * Return true iff $path (raw or 6-pass percent-decoded lowercase) targets /v1/time* or /v1/sandbox/time*.
     *
     * @throws InvalidArgumentException
     */
    public static function isUnsignedRoute(string $path): bool
    {
        $cleanPath = self::validateApiPath($path);
        $inspection = self::inspectMultiPassPercent($cleanPath);
        if ($inspection['exceeded']) {
            throw new InvalidArgumentException('API request path contains excessive nested percent-encoding.');
        }

        foreach ($inspection['passes'] as $candidate) {
            if (str_contains($candidate, ';')) {
                throw new InvalidArgumentException('API request path must not contain matrix parameters (";").');
            }
            $normalized = self::normalizeRouteCandidate($candidate);
            if (
                self::matchesRoutePrefix($normalized, '/v1/time')
                || self::matchesRoutePrefix($normalized, '/v1/sandbox/time')
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Enforce Paymos route-vs-role and environment policy across raw + up to 6 percent-decoded lowercase passes.
     *
     * @param array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string} $keyMeta
     * @throws InvalidArgumentException
     */
    public static function validateKeyForRoute(array $keyMeta, string $path): void
    {
        $cleanPath = self::validateApiPath($path);
        $inspection = self::inspectMultiPassPercent($cleanPath);
        if ($inspection['exceeded']) {
            throw new InvalidArgumentException('API request path contains excessive nested percent-encoding.');
        }

        foreach ($inspection['passes'] as $candidate) {
            self::validateSingleRoutePass($keyMeta, $candidate);
        }
    }

    /**
     * Build the exact 5-line canonical Paymos string-to-sign:
     *   {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}
     *
     * @param array<string, mixed>|string|null $query
     * @throws InvalidArgumentException
     */
    public static function buildStringToSign(
        int|string $timestamp,
        string $method,
        string $path,
        array|string|null $query = '',
        ?string $body = null
    ): string {
        $tsStr = self::normalizeSigningTimestamp($timestamp);
        if (preg_match(self::ASCII_METHOD_RE, $method) !== 1) {
            throw new InvalidArgumentException('HTTP method must be a non-empty ASCII alphabetic token.');
        }
        $upperMethod = strtoupper($method);
        $cleanPath = self::validateApiPath($path);
        $queryStr = self::canonicalizeQuery($query);
        $bodyHash = self::sha256BodyHash($body);

        return $tsStr . "\n" . $upperMethod . "\n" . $cleanPath . "\n" . $queryStr . "\n" . $bodyHash;
    }

    /**
     * Compute canonical Paymos HMAC-SHA256 request signing headers.
     *
     * @param array<string, mixed>|string|null $query
     * @return array{
     *   base_url:string,
     *   timestamp:string,
     *   body_hash:string,
     *   string_to_sign:string,
     *   signature:string,
     *   authorization:string,
     *   headers:array{Authorization:string, X-Request-Timestamp:string}
     * }
     * @throws InvalidArgumentException
     */
    public static function signRequest(
        string $apiKey,
        string $apiSecret,
        int|string $timestamp,
        string $method,
        string $path,
        array|string|null $query = '',
        ?string $body = null,
        string $baseUrl = Catalog::API_BASE_URL,
        bool $allowLoopbackHttp = false,
        ?bool $testMode = null
    ): array {
        $cleanBase = self::validateApiBaseUrl($baseUrl, $allowLoopbackHttp);
        $keyMeta = $testMode !== null
            ? self::validateTestModeParity($testMode, $apiKey, $apiSecret)
            : Redactor::validateCredentialPair($apiKey, $apiSecret);

        $tsStr = self::normalizeSigningTimestamp($timestamp);
        if (preg_match(self::ASCII_METHOD_RE, $method) !== 1) {
            throw new InvalidArgumentException('HTTP method must be a non-empty ASCII alphabetic token.');
        }
        $upperMethod = strtoupper($method);
        $cleanPath = self::validateApiPath($path);
        self::rejectCredentialPrefixInValue($cleanPath, 'Request path');
        self::validateKeyForRoute($keyMeta, $cleanPath);
        $queryStr = self::canonicalizeQuery($query);

        self::rejectActiveSecretInComponent($cleanPath, $apiSecret, 'Request path');
        self::rejectActiveSecretInComponent($queryStr, $apiSecret, 'Query string');

        $bodyHash = self::sha256BodyHash($body);
        $canonical = $tsStr . "\n" . $upperMethod . "\n" . $cleanPath . "\n" . $queryStr . "\n" . $bodyHash;
        $signature = base64_encode(hash_hmac('sha256', $canonical, $apiSecret, true));
        $authorization = Catalog::AUTHORIZATION_SCHEME_PREFIX . $apiKey . ':' . $signature;

        return [
            'base_url'       => $cleanBase,
            'timestamp'      => $tsStr,
            'body_hash'      => $bodyHash,
            'string_to_sign' => $canonical,
            'signature'      => $signature,
            'authorization'  => $authorization,
            'headers'        => [
                Catalog::AUTHORIZATION_HEADER     => $authorization,
                Catalog::REQUEST_TIMESTAMP_HEADER => $tsStr,
            ],
        ];
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function normalizeSigningTimestamp(int|string $timestamp): string
    {
        if (is_int($timestamp)) {
            if ($timestamp <= 0 || $timestamp > Catalog::MAX_UNIX_TIMESTAMP) {
                throw new InvalidArgumentException(
                    'Request timestamp must be between 1 and ' . Catalog::MAX_UNIX_TIMESTAMP . '.'
                );
            }

            return (string) $timestamp;
        }

        if (preg_match(self::CANONICAL_POSITIVE_INT_RE, $timestamp) !== 1 || strlen($timestamp) > 12) {
            throw new InvalidArgumentException('Request timestamp must be a canonical positive Unix integer string.');
        }
        $parsed = (int) $timestamp;
        if ($parsed <= 0 || $parsed > Catalog::MAX_UNIX_TIMESTAMP) {
            throw new InvalidArgumentException(
                'Request timestamp must be between 1 and ' . Catalog::MAX_UNIX_TIMESTAMP . '.'
            );
        }

        return $timestamp;
    }

    private static function normalizeRouteCandidate(string $path): string
    {
        $lowered = strtolower($path);
        if (strlen($lowered) > 1 && str_ends_with($lowered, '/')) {
            $lowered = substr($lowered, 0, -1);
        }

        return $lowered;
    }

    private static function matchesRoutePrefix(string $normalizedLowerPath, string $prefix): bool
    {
        return $normalizedLowerPath === $prefix || str_starts_with($normalizedLowerPath, $prefix . '/');
    }

    /**
     * @param array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string} $keyMeta
     * @throws InvalidArgumentException
     */
    private static function validateSingleRoutePass(array $keyMeta, string $candidatePath): void
    {
        if (str_contains($candidatePath, ';')) {
            throw new InvalidArgumentException('API request path must not contain matrix parameters (";").');
        }
        $normalized = self::normalizeRouteCandidate($candidatePath);

        if (
            self::matchesRoutePrefix($normalized, '/v1/time')
            || self::matchesRoutePrefix($normalized, '/v1/sandbox/time')
        ) {
            throw new InvalidArgumentException(
                'GET /v1/time (and /v1/sandbox/time) are unsigned anonymous endpoints and must not be signed with an API key.'
            );
        }

        if (self::matchesRoutePrefix($normalized, '/v1/sandbox')) {
            if ($keyMeta['environment'] !== 'sandbox') {
                throw new InvalidArgumentException(
                    'Sandbox routes (/v1/sandbox/...) require a Sandbox (*_test_*) API key and secret.'
                );
            }
            if (
                self::matchesRoutePrefix($normalized, '/v1/sandbox/withdrawals')
                || self::matchesRoutePrefix($normalized, '/v1/sandbox/balances')
            ) {
                if ($keyMeta['role'] !== 'payout') {
                    throw new InvalidArgumentException('Sandbox balance and withdrawal routes require a Payout key (rk_test_*).');
                }
            } elseif (
                self::matchesRoutePrefix($normalized, '/v1/sandbox/invoices')
                || self::matchesRoutePrefix($normalized, '/v1/sandbox/payment-channels')
                || self::matchesRoutePrefix($normalized, '/v1/sandbox/payment-channel-deposits')
                || self::matchesRoutePrefix($normalized, '/v1/sandbox/refunds')
            ) {
                if ($keyMeta['role'] !== 'payment') {
                    throw new InvalidArgumentException(
                        'Sandbox invoice, payment channel, and refund routes require a Payment key (pk_test_*).'
                    );
                }
            }

            return;
        }

        if (
            self::matchesRoutePrefix($normalized, '/v1/balances')
            || self::matchesRoutePrefix($normalized, '/v1/withdrawals')
        ) {
            if ($keyMeta['role'] !== 'payout') {
                throw new InvalidArgumentException(
                    'Balance and withdrawal routes require a Payout key (rk_live_* or rk_test_*).'
                );
            }

            return;
        }

        if (
            self::matchesRoutePrefix($normalized, '/v1/invoices')
            || self::matchesRoutePrefix($normalized, '/v1/payment-channels')
            || self::matchesRoutePrefix($normalized, '/v1/payment-channel-deposits')
            || self::matchesRoutePrefix($normalized, '/v1/refunds')
        ) {
            if ($keyMeta['role'] !== 'payment') {
                throw new InvalidArgumentException(
                    'Invoice, payment channel, and refund routes require a Payment key (pk_live_* or pk_test_*).'
                );
            }
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function rejectCredentialPrefixInValue(string $value, string $label): void
    {
        if ($value === '') {
            return;
        }
        if (Redactor::redactSecrets($value) === Redactor::REDACTED) {
            throw new InvalidArgumentException(
                "{$label} contains disallowed Paymos credentials or nested escape evasion."
            );
        }
        foreach (Redactor::decodeEscapedVariants($value) as $variant) {
            if (Redactor::containsControlChar($variant)) {
                throw new InvalidArgumentException("{$label} must not contain control characters.");
            }
            if (Redactor::containsAnchoredSecretPrefix($variant)) {
                throw new InvalidArgumentException("{$label} must not contain Paymos credential prefixes.");
            }
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function rejectActiveSecretInComponent(string $component, string $apiSecret, string $label): void
    {
        if ($component === '' || $apiSecret === '') {
            return;
        }
        $encodedUpper = self::rfc3986Encode($apiSecret);
        $encodedLower = strtolower($encodedUpper);
        if (
            str_contains($component, $apiSecret)
            || str_contains($component, $encodedUpper)
            || str_contains($component, $encodedLower)
        ) {
            throw new InvalidArgumentException("{$label} must not contain the API signing secret.");
        }
        foreach (Redactor::decodeEscapedVariants($component) as $variant) {
            if (
                str_contains($variant, $apiSecret)
                || str_contains($variant, $encodedUpper)
                || str_contains($variant, $encodedLower)
            ) {
                throw new InvalidArgumentException("{$label} must not contain an encoded API signing secret.");
            }
        }
    }
}
