<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

use InvalidArgumentException;
use Money\Currencies;
use Money\Currencies\AggregateCurrencies;
use Money\Currencies\CurrencyList;
use Money\Currencies\ISOCurrencies;
use Omnipay\Common\Exception\InvalidRequestException;
use Omnipay\Common\Message\AbstractRequest;
use Omnipay\Paymos\Exception\ApiException;
use Omnipay\Paymos\Support\Catalog;
use Omnipay\Paymos\Support\ProblemDetails;
use Omnipay\Paymos\Support\Redactor;
use Omnipay\Paymos\Support\Signer;
use Omnipay\Paymos\Support\WebhookVerifier;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;
use RuntimeException;
use Throwable;

/**
 * Base request for Paymos Merchant API v1 Omnipay v3 messages.
 *
 * Security invariants:
 * - Origin lock to https://api.paymos.io (loopback HTTP requires strict bool allowLoopbackHttp=true)
 * - Strict testMode vs key/secret environment parity check
 * - Strict no-redirect handling on API responses (3xx fails closed)
 * - Bounded 1 MiB response stream reading in 8 KiB chunks
 * - Strict duplicate-key-rejecting RFC 8259 JSON parsing on 2xx responses
 * - RFC 9457 ProblemDetails sanitization on >= 400 responses
 * - Zero secret leakage in getData(), exceptions, or __debugInfo()
 */
abstract class AbstractPaymosRequest extends AbstractRequest
{
    private const DEBUG_SENSITIVE_KEY_RE = '/(?:^authorization$|^proxy-authorization$|^cookie$|^set-cookie$|^x-webhook-signature$|secret|token|key|signature)/i';
    private const DEBUG_MAX_DEPTH = 8;

    public function getApiKey(): string
    {
        return (string) $this->getParameter('apiKey');
    }

    public function setApiKey(string $value): self
    {
        return $this->setParameter('apiKey', $value);
    }

    public function getApiSecret(): string
    {
        return (string) $this->getParameter('apiSecret');
    }

    public function setApiSecret(string $value): self
    {
        return $this->setParameter('apiSecret', $value);
    }

    public function getWebhookSecret(): string
    {
        return (string) $this->getParameter('webhookSecret');
    }

    public function setWebhookSecret(string $value): self
    {
        return $this->setParameter('webhookSecret', $value);
    }

    public function getPreviousWebhookSecret(): string
    {
        return (string) $this->getParameter('previousWebhookSecret');
    }

    public function setPreviousWebhookSecret(string $value): self
    {
        return $this->setParameter('previousWebhookSecret', $value);
    }

    public function getProjectId(): string
    {
        return (string) $this->getParameter('projectId');
    }

    public function setProjectId(string $value): self
    {
        return $this->setParameter('projectId', $value);
    }

    public function getBaseUrl(): string
    {
        $val = $this->getParameter('baseUrl');

        return is_string($val) && $val !== '' ? $val : Catalog::API_BASE_URL;
    }

    public function setBaseUrl(string $value): self
    {
        return $this->setParameter('baseUrl', $value);
    }

    public function getAllowLoopbackHttp(): mixed
    {
        return $this->getParameter('allowLoopbackHttp');
    }

    public function setAllowLoopbackHttp(mixed $value): self
    {
        return $this->setParameter('allowLoopbackHttp', $value);
    }

    public function getWebhookToleranceSeconds(): mixed
    {
        return $this->getParameter('webhookToleranceSeconds');
    }

    public function setWebhookToleranceSeconds(mixed $value): self
    {
        return $this->setParameter('webhookToleranceSeconds', $value);
    }

    public function getTimeoutSeconds(): mixed
    {
        return $this->getParameter('timeoutSeconds');
    }

    public function setTimeoutSeconds(mixed $value): self
    {
        return $this->setParameter('timeoutSeconds', $value);
    }

    public function getTestMode()
    {
        return $this->getParameter('testMode');
    }

    public function setTestMode($value)
    {
        return $this->setParameter('testMode', $value);
    }

    /**
     * Strictly validate testMode as an explicit bool (defaults to false when null).
     *
     * Rejects non-boolean values such as 'false' or '0' that PHP would otherwise coerce
     * to true (sandbox).
     *
     * @throws InvalidRequestException
     */
    public function requireStrictTestMode(): bool
    {
        $raw = $this->getParameter('testMode');
        if ($raw === null) {
            return false;
        }
        if (!is_bool($raw)) {
            throw new InvalidRequestException('testMode must be a strict boolean.');
        }

        return $raw;
    }

    /**
     * Verify that any configured apiKey/apiSecret environment prefixes match $expectedTestMode.
     *
     * Allows webhook-only configurations where both apiKey and apiSecret are empty, while
     * failing closed when either credential is malformed or belongs to the opposite environment.
     */
    public function hasConsistentCredentialEnvironment(bool $expectedTestMode): bool
    {
        $expectedEnv = $expectedTestMode ? 'sandbox' : 'live';

        $apiKey = $this->getApiKey();
        if ($apiKey !== '') {
            try {
                $keyMeta = Redactor::classifyApiKey($apiKey);
            } catch (InvalidArgumentException) {
                return false;
            }
            if ($keyMeta['environment'] !== $expectedEnv) {
                return false;
            }
        }

        $apiSecret = $this->getApiSecret();
        if ($apiSecret !== '') {
            try {
                $secretEnv = Redactor::validateApiSecret($apiSecret);
            } catch (InvalidArgumentException) {
                return false;
            }
            if ($secretEnv !== $expectedEnv) {
                return false;
            }
        }

        return true;
    }

    /**
     * Strictly validate allowLoopbackHttp as an explicit bool (defaults to false when null).
     *
     * @throws InvalidRequestException
     */
    protected function requireStrictAllowLoopbackHttp(): bool
    {
        $raw = $this->getParameter('allowLoopbackHttp');
        if ($raw === null) {
            return false;
        }
        if (!is_bool($raw)) {
            throw new InvalidRequestException('allowLoopbackHttp must be a strict boolean.');
        }

        return $raw;
    }

    /**
     * Strictly validate webhookToleranceSeconds as int in 0..86400 (defaults to 300 when null).
     *
     * @throws InvalidRequestException
     */
    protected function requireStrictWebhookToleranceSeconds(): int
    {
        $raw = $this->getParameter('webhookToleranceSeconds');
        if ($raw === null) {
            return Catalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
        }
        if (
            !is_int($raw)
            || $raw < Catalog::MIN_WEBHOOK_TOLERANCE_SECONDS
            || $raw > Catalog::MAX_WEBHOOK_TOLERANCE_SECONDS
        ) {
            throw new InvalidRequestException(
                'webhookToleranceSeconds must be an integer between '
                . Catalog::MIN_WEBHOOK_TOLERANCE_SECONDS
                . ' and '
                . Catalog::MAX_WEBHOOK_TOLERANCE_SECONDS
                . '.'
            );
        }

        return $raw;
    }

    /**
     * Strictly validate timeoutSeconds as int in 1..120 (defaults to 15 when null).
     *
     * @throws InvalidRequestException
     */
    protected function requireStrictTimeoutSeconds(): int
    {
        $raw = $this->getParameter('timeoutSeconds');
        if ($raw === null) {
            return Catalog::DEFAULT_TIMEOUT_SECONDS;
        }
        if (
            !is_int($raw)
            || $raw < Catalog::MIN_TIMEOUT_SECONDS
            || $raw > Catalog::MAX_TIMEOUT_SECONDS
        ) {
            throw new InvalidRequestException(
                'timeoutSeconds must be an integer between '
                . Catalog::MIN_TIMEOUT_SECONDS
                . ' and '
                . Catalog::MAX_TIMEOUT_SECONDS
                . '.'
            );
        }

        return $raw;
    }

    public function getRequestTimestamp(): ?int
    {
        $val = $this->getParameter('requestTimestamp');

        return is_int($val) ? $val : null;
    }

    /**
     * Optional deterministic Unix timestamp override for reproducible signing tests.
     *
     * @throws InvalidRequestException
     */
    public function setRequestTimestamp(mixed $value): self
    {
        if ($value !== null && (!is_int($value) || $value <= 0 || $value > Catalog::MAX_UNIX_TIMESTAMP)) {
            throw new InvalidRequestException('requestTimestamp must be a positive Unix timestamp integer.');
        }

        return $this->setParameter('requestTimestamp', $value);
    }

    /**
     * Extend MoneyPHP currencies with Paymos's exact 45 ISO 4217 fiats, 4 stablecoins (2dp),
     * and gold-backed XAUT (6dp).
     */
    protected function getCurrencies(): Currencies
    {
        return new AggregateCurrencies([
            new CurrencyList(Catalog::FIAT_MINOR_UNITS),
            new ISOCurrencies(),
            new CurrencyList(Catalog::CRYPTO_MINOR_UNITS),
        ]);
    }

    /**
     * Send an HMAC-SHA256 signed request to the Paymos Merchant API v1.
     *
     * @param array<string, mixed>|string|null $query
     * @return array{http_status:int, body:?array<string, mixed>, problem:?ProblemDetails}
     * @throws InvalidRequestException
     * @throws ApiException
     */
    protected function sendSignedApiRequest(
        string $method,
        string $path,
        array|string|null $query = '',
        ?string $jsonBody = null
    ): array {
        $apiKey = $this->getApiKey();
        $apiSecret = $this->getApiSecret();
        $explicitSecrets = $this->collectActiveSecrets();

        $allowLoopback = $this->requireStrictAllowLoopbackHttp();
        $testMode = $this->requireStrictTestMode();
        $this->requireStrictTimeoutSeconds();

        try {
            $timestamp = $this->getRequestTimestamp() ?? time();
            $signed = Signer::signRequest(
                $apiKey,
                $apiSecret,
                $timestamp,
                $method,
                $path,
                $query,
                $jsonBody,
                $this->getBaseUrl(),
                $allowLoopback,
                $testMode
            );
            $canonicalQuery = Signer::canonicalizeQuery($query);
            $cleanPath = Signer::validateApiPath($path);
        } catch (InvalidArgumentException $e) {
            throw new InvalidRequestException(
                Redactor::redactAndTruncate($e->getMessage(), 240, $explicitSecrets),
                0,
                null
            );
        }

        $headers = [
            'Accept'                             => 'application/json',
            'Accept-Encoding'                    => 'identity',
            'User-Agent'                         => Catalog::userAgent(),
            Catalog::AUTHORIZATION_HEADER        => $signed['authorization'],
            Catalog::REQUEST_TIMESTAMP_HEADER    => $signed['timestamp'],
        ];
        if ($jsonBody !== null && $jsonBody !== '') {
            $headers['Content-Type'] = 'application/json; charset=utf-8';
        }

        $url = $signed['base_url'] . $cleanPath . $canonicalQuery;

        return $this->dispatchHttpRequest(strtoupper($method), $url, $headers, $jsonBody, $explicitSecrets);
    }

    /**
     * Send a strictly UNSIGNED request (ONLY permitted for /v1/time*).
     * NEVER sends Authorization or X-Request-Timestamp headers.
     *
     * @param array<string, mixed>|string|null $query
     * @return array{http_status:int, body:?array<string, mixed>, problem:?ProblemDetails}
     * @throws InvalidRequestException
     * @throws ApiException
     */
    protected function sendUnsignedApiRequest(
        string $method,
        string $path,
        array|string|null $query = ''
    ): array {
        $explicitSecrets = $this->collectActiveSecrets();

        $allowLoopback = $this->requireStrictAllowLoopbackHttp();
        $this->requireStrictTimeoutSeconds();

        try {
            $cleanBase = Signer::validateApiBaseUrl($this->getBaseUrl(), $allowLoopback);
            $cleanPath = Signer::validateApiPath($path);
            if (!Signer::isUnsignedRoute($cleanPath)) {
                throw new InvalidArgumentException('Only GET /v1/time may be invoked without HMAC-SHA256 signing.');
            }
            $canonicalQuery = Signer::canonicalizeQuery($query);
        } catch (InvalidArgumentException $e) {
            throw new InvalidRequestException(
                Redactor::redactAndTruncate($e->getMessage(), 240, $explicitSecrets),
                0,
                null
            );
        }

        $headers = [
            'Accept'          => 'application/json',
            'Accept-Encoding' => 'identity',
            'User-Agent'      => Catalog::userAgent(),
        ];

        $url = $cleanBase . $cleanPath . $canonicalQuery;

        return $this->dispatchHttpRequest(strtoupper($method), $url, $headers, null, $explicitSecrets);
    }

    /**
     * @param array<string, string> $headers
     * @param list<string>          $explicitSecrets
     * @return array{http_status:int, body:?array<string, mixed>, problem:?ProblemDetails}
     * @throws ApiException
     */
    private function dispatchHttpRequest(
        string $method,
        string $url,
        array $headers,
        ?string $body,
        array $explicitSecrets
    ): array {
        try {
            $httpResponse = $this->httpClient->request($method, $url, $headers, $body);
        } catch (Throwable) {
            throw new ApiException(
                ProblemDetails::create(502, 'transport_error', 'Paymos API transport error.', 'Bad Gateway')
            );
        }

        return $this->parseHttpResponse($httpResponse, $explicitSecrets);
    }

    /**
     * @param list<string> $explicitSecrets
     * @return array{http_status:int, body:?array<string, mixed>, problem:?ProblemDetails}
     * @throws ApiException
     */
    private function parseHttpResponse(ResponseInterface $httpResponse, array $explicitSecrets): array
    {
        $status = $httpResponse->getStatusCode();

        // Fail closed on 3xx redirects: API calls must never follow redirects
        if ($status >= 300 && $status <= 399) {
            throw new ApiException(
                ProblemDetails::create(
                    502,
                    'redirect_not_allowed',
                    'Paymos API returned an unexpected HTTP redirect; redirects are never followed.',
                    'Bad Gateway'
                )
            );
        }

        $stream = $httpResponse->getBody();
        $reportedSize = $stream->getSize();
        if (is_int($reportedSize) && $reportedSize > Catalog::MAX_RESPONSE_BYTES) {
            throw new ApiException(
                ProblemDetails::create(
                    502,
                    'response_too_large',
                    'Paymos API response exceeded the 1 MiB safety limit.',
                    'Bad Gateway'
                )
            );
        }

        try {
            $rawBody = $this->readBoundedBody($stream, Catalog::MAX_RESPONSE_BYTES);
        } catch (Throwable) {
            throw new ApiException(
                ProblemDetails::create(502, 'transport_error', 'Paymos API transport error.', 'Bad Gateway')
            );
        }

        if (strlen($rawBody) > Catalog::MAX_RESPONSE_BYTES) {
            throw new ApiException(
                ProblemDetails::create(
                    502,
                    'response_too_large',
                    'Paymos API response exceeded the 1 MiB safety limit.',
                    'Bad Gateway'
                )
            );
        }

        if ($status >= 400) {
            return [
                'http_status' => $status,
                'body'        => null,
                'problem'     => ProblemDetails::fromUpstream($status, $rawBody, $explicitSecrets),
            ];
        }

        if ($status < 200 || $status >= 300) {
            throw new ApiException(
                ProblemDetails::create(
                    502,
                    'unexpected_status',
                    "Paymos API returned unexpected HTTP status {$status}.",
                    'Bad Gateway'
                )
            );
        }

        try {
            $parsed = WebhookVerifier::strictJsonDecode($rawBody);
        } catch (RuntimeException) {
            throw new ApiException(
                ProblemDetails::create(
                    502,
                    'invalid_upstream_payload',
                    'Paymos API returned a malformed JSON response.',
                    'Bad Gateway'
                )
            );
        }

        if (!$parsed['is_object'] || !is_array($parsed['value'])) {
            throw new ApiException(
                ProblemDetails::create(
                    502,
                    'invalid_upstream_payload',
                    'Paymos API response must be a JSON object.',
                    'Bad Gateway'
                )
            );
        }

        /** @var array<string, mixed> $decoded */
        $decoded = $parsed['value'];

        return [
            'http_status' => $status,
            'body'        => $decoded,
            'problem'     => null,
        ];
    }

    /**
     * Read a PSR-7 stream up to ($maxBytes + 1) bytes in bounded 8 KiB chunks.
     */
    private function readBoundedBody(StreamInterface $stream, int $maxBytes): string
    {
        if ($stream->isSeekable()) {
            $stream->rewind();
        }
        $limit = $maxBytes + 1;
        $buffer = '';
        $received = 0;

        while (!$stream->eof() && $received < $limit) {
            $chunkSize = min(8192, $limit - $received);
            $chunk = $stream->read($chunkSize);
            if ($chunk === '') {
                break;
            }
            $buffer .= $chunk;
            $received += strlen($chunk);
        }

        return $buffer;
    }

    /**
     * @return list<string>
     */
    protected function collectActiveSecrets(): array
    {
        $secrets = [];
        foreach ([$this->getApiSecret(), $this->getWebhookSecret(), $this->getPreviousWebhookSecret()] as $candidate) {
            if ($candidate !== '') {
                $secrets[] = $candidate;
            }
        }

        return $secrets;
    }

    /**
     * Sanitized debug info preventing secret leakage in var_dump() or stack inspection.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        $activeSecrets = $this->collectActiveSecrets();
        $safeParams = $this->sanitizeDebugArray($this->getParameters(), $activeSecrets, 0, true);

        return [
            'class'      => static::class,
            'parameters' => $safeParams,
        ];
    }

    /**
     * @param array<int|string, mixed> $values
     * @param list<string>             $activeSecrets
     * @return array<int|string, mixed>
     */
    private function sanitizeDebugArray(array $values, array $activeSecrets, int $depth, bool $isRoot): array
    {
        if ($depth >= self::DEBUG_MAX_DEPTH) {
            return ['...' => '[TRUNCATED]'];
        }

        $out = [];
        $secretKeys = ['apiSecret' => true, 'webhookSecret' => true, 'previousWebhookSecret' => true];

        foreach ($values as $key => $val) {
            $keyStr = is_string($key) ? $key : null;
            if ($isRoot && $keyStr === 'apiKey') {
                $out[$key] = is_string($val) ? Redactor::maskKey($val) : '(invalid)';
                continue;
            }
            if ($isRoot && $keyStr !== null && isset($secretKeys[$keyStr])) {
                $out[$key] = (is_string($val) && $val !== '') ? Redactor::REDACTED : '(not configured)';
                continue;
            }
            if ($keyStr !== null && preg_match(self::DEBUG_SENSITIVE_KEY_RE, $keyStr) === 1) {
                $out[$key] = Redactor::REDACTED;
                continue;
            }
            if (
                is_array($val)
                && count($val) === 2
                && array_is_list($val)
                && is_string($val[0])
                && preg_match(self::DEBUG_SENSITIVE_KEY_RE, $val[0]) === 1
            ) {
                $out[$key] = [$val[0], Redactor::REDACTED];
                continue;
            }

            $out[$key] = $this->sanitizeDebugValue($val, $activeSecrets, $depth + 1);
        }

        return $out;
    }

    /**
     * @param list<string> $activeSecrets
     */
    private function sanitizeDebugValue(mixed $val, array $activeSecrets, int $depth): mixed
    {
        if (is_string($val)) {
            return Redactor::redactAndTruncate($val, 160, $activeSecrets);
        }
        if (is_array($val)) {
            return $this->sanitizeDebugArray($val, $activeSecrets, $depth, false);
        }
        if (is_int($val) || is_float($val) || is_bool($val) || $val === null) {
            return $val;
        }

        return get_debug_type($val);
    }
}
