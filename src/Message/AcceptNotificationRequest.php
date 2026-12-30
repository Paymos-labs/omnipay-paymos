<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

use Omnipay\Paymos\Exception\WebhookException;
use Omnipay\Paymos\Support\ProblemDetails;
use Omnipay\Paymos\Support\WebhookVerifier;

/**
 * Verify an incoming Paymos webhook HTTP delivery via X-Webhook-Signature BEFORE JSON decode.
 *
 * Reads from the injected Symfony Request by default or from explicit options:
 * - httpMethod: string (default: real HTTP method from Request, never overridden)
 * - headers: array<int|string, mixed> (default: all raw headers from Request)
 * - rawBody: string (default: raw content from Request)
 * - queryParams: array<string, mixed> (default: query params from Request)
 * - nowSeconds: ?int (default: current Unix timestamp)
 * - requireKnownEventType: bool (default: false)
 */
final class AcceptNotificationRequest extends AbstractPaymosRequest
{
    private ?string $boundedBodyCache = null;

    public function getHttpMethod(): ?string
    {
        $val = $this->getParameter('httpMethod');

        return is_string($val) ? $val : null;
    }

    public function setHttpMethod(?string $value): self
    {
        return $this->setParameter('httpMethod', $value);
    }

    /**
     * @return array<int|string, mixed>|null
     */
    public function getHeaders(): ?array
    {
        $val = $this->getParameter('headers');

        return is_array($val) ? $val : null;
    }

    /**
     * @param array<int|string, mixed>|null $value
     */
    public function setHeaders(?array $value): self
    {
        return $this->setParameter('headers', $value);
    }

    public function getRawBody(): ?string
    {
        $val = $this->getParameter('rawBody');

        return is_string($val) ? $val : null;
    }

    public function setRawBody(?string $value): self
    {
        $this->boundedBodyCache = null;

        return $this->setParameter('rawBody', $value);
    }

    public function getRawQueryString(): ?string
    {
        $val = $this->getParameter('rawQueryString');

        return is_string($val) ? $val : null;
    }

    public function setRawQueryString(?string $value): self
    {
        return $this->setParameter('rawQueryString', $value);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getQueryParams(): ?array
    {
        $val = $this->getParameter('queryParams');

        return is_array($val) ? $val : null;
    }

    /**
     * @param array<string, mixed>|null $value
     */
    public function setQueryParams(?array $value): self
    {
        return $this->setParameter('queryParams', $value);
    }

    public function getNowSeconds(): ?int
    {
        $val = $this->getParameter('nowSeconds');

        return is_int($val) ? $val : null;
    }

    public function setNowSeconds(?int $value): self
    {
        return $this->setParameter('nowSeconds', $value);
    }

    public function getRequireKnownEventType(): bool
    {
        return $this->getParameter('requireKnownEventType') === true;
    }

    public function setRequireKnownEventType(bool $value): self
    {
        return $this->setParameter('requireKnownEventType', $value);
    }

    /**
     * Verify HTTP framing, raw X-Webhook-Signature, and strict RFC 8259 JSON envelope.
     *
     * @return array<string, mixed> Verified Paymos webhook event envelope (zero secrets).
     * @throws WebhookException Carrying a uniform non-oracle RFC 9457 ProblemDetails (400/401/405/413/415).
     */
    public function getData(): array
    {
        $method = $this->getHttpMethod();
        if ($method === null) {
            $serverMethod = $this->httpRequest->server->get('REQUEST_METHOD');
            $method = is_string($serverMethod) && $serverMethod !== ''
                ? $serverMethod
                : $this->httpRequest->getRealMethod();
        }

        $headers = $this->getHeaders();
        if ($headers === null) {
            $headers = $this->extractSymfonyHeaders();
        }

        $rawQueryString = $this->getRawQueryString();
        if ($rawQueryString === null) {
            $serverQs = $this->httpRequest->server->get('QUERY_STRING');
            $rawQueryString = is_string($serverQs) ? $serverQs : null;
        }

        $queryParams = $this->getQueryParams();
        if ($queryParams === null) {
            $queryParams = $this->httpRequest->query->all();
            if (WebhookVerifier::containsMethodOverrideInParams($this->httpRequest->request->all())) {
                throw new WebhookException(
                    WebhookVerifier::problemForFailure(405),
                    'method_override_forbidden'
                );
            }
        }

        $toleranceSeconds = $this->requireStrictWebhookToleranceSeconds();
        $expectedTestMode = $this->requireStrictTestMode();

        $rawBody = $this->getRawBody();
        if ($rawBody === null) {
            WebhookVerifier::validateHttpRequestPreBody(
                $method,
                $headers,
                $queryParams,
                $rawQueryString,
                WebhookVerifier::MAX_BODY_BYTES
            );
            if ($this->boundedBodyCache === null) {
                $this->boundedBodyCache = $this->readBoundedSymfonyBody(WebhookVerifier::MAX_BODY_BYTES);
            }
            $rawBody = $this->boundedBodyCache;
        }

        $previousSecret = $this->getPreviousWebhookSecret();

        $verified = WebhookVerifier::verifyHttpRequest(
            $method,
            $headers,
            $rawBody,
            $this->getWebhookSecret(),
            $previousSecret !== '' ? $previousSecret : null,
            $toleranceSeconds,
            $this->getNowSeconds(),
            $queryParams,
            $this->getRequireKnownEventType(),
            WebhookVerifier::MAX_BODY_BYTES,
            $rawQueryString
        );

        $event = $verified['event'];
        $eventData = isset($event['data']) && is_array($event['data']) ? $event['data'] : [];
        $rawIsTest = array_key_exists('is_test', $eventData) ? $eventData['is_test'] : null;

        if (!is_bool($rawIsTest)) {
            throw new WebhookException(
                WebhookVerifier::problemForFailure(400, 'invalid_payload'),
                'invalid_is_test'
            );
        }

        if (!$this->hasConsistentCredentialEnvironment($expectedTestMode)) {
            throw new WebhookException(
                ProblemDetails::create(
                    403,
                    'environment_mismatch',
                    'Configured gateway API credentials do not match the configured gateway testMode.',
                    'Forbidden'
                ),
                'environment_mismatch'
            );
        }

        if ($rawIsTest !== $expectedTestMode) {
            throw new WebhookException(
                ProblemDetails::create(
                    403,
                    'environment_mismatch',
                    'Webhook event environment does not match the configured gateway testMode.',
                    'Forbidden'
                ),
                'environment_mismatch'
            );
        }

        $configuredProjectId = trim($this->getProjectId());
        if ($configuredProjectId !== '') {
            $eventProjectId = $eventData['project_id'] ?? null;
            if (!is_string($eventProjectId) || $eventProjectId !== $configuredProjectId) {
                throw new WebhookException(
                    ProblemDetails::create(
                        403,
                        'project_mismatch',
                        'Webhook event project_id does not match the configured gateway projectId.',
                        'Forbidden'
                    ),
                    'project_mismatch'
                );
            }
        }

        return $event;
    }

    /**
     * @param array<string, mixed> $data
     */
    public function sendData($data): AcceptNotificationResponse
    {
        return new AcceptNotificationResponse($this, $data, 200);
    }

    /**
     * Read the Symfony request body stream in bounded 8 KiB chunks stopping at ($maxBytes + 1)
     * bytes so oversized payloads never cause unbounded memory allocation.
     *
     * @throws WebhookException
     */
    private function readBoundedSymfonyBody(int $maxBytes): string
    {
        $stream = $this->httpRequest->getContent(true);
        if (!is_resource($stream)) {
            throw new WebhookException(
                WebhookVerifier::problemForFailure(400, 'invalid_payload'),
                'invalid_body_stream'
            );
        }

        $meta = stream_get_meta_data($stream);
        if (!empty($meta['seekable'])) {
            @rewind($stream);
        }

        $limit = $maxBytes + 1;
        $buffer = '';
        $received = 0;

        while (!feof($stream) && $received < $limit) {
            $chunkSize = min(8192, $limit - $received);
            $chunk = fread($stream, $chunkSize);
            if ($chunk === false) {
                throw new WebhookException(
                    WebhookVerifier::problemForFailure(400, 'invalid_payload'),
                    'invalid_body_stream'
                );
            }
            if ($chunk === '') {
                break;
            }
            $buffer .= $chunk;
            $received += strlen($chunk);
        }

        return $buffer;
    }

    /**
     * Preserve all raw HTTP header values from Symfony's HeaderBag (including duplicates and empty/null values).
     *
     * @return array<string, list<string>>
     */
    private function extractSymfonyHeaders(): array
    {
        $out = [];
        foreach ($this->httpRequest->headers->all() as $name => $values) {
            if (!is_string($name)) {
                continue;
            }
            if ($values === []) {
                $out[$name] = [''];
                continue;
            }
            $cleanValues = [];
            foreach ($values as $val) {
                if ($val === null) {
                    $cleanValues[] = '';
                } elseif (is_string($val)) {
                    $cleanValues[] = $val;
                }
            }
            if ($cleanValues !== []) {
                $out[$name] = $cleanValues;
            }
        }

        return $out;
    }
}
