<?php

declare(strict_types=1);

namespace Omnipay\Paymos;

use InvalidArgumentException;
use Omnipay\Common\AbstractGateway;
use Omnipay\Common\Http\Client;
use Omnipay\Common\Http\ClientInterface;
use Omnipay\Paymos\Message\AcceptNotificationRequest;
use Omnipay\Paymos\Message\CancelInvoiceRequest;
use Omnipay\Paymos\Message\FetchServerTimeRequest;
use Omnipay\Paymos\Message\FetchTransactionRequest;
use Omnipay\Paymos\Message\PurchaseRequest;
use Omnipay\Paymos\Message\RefundRequest;
use Omnipay\Paymos\Support\Catalog;
use Omnipay\Paymos\Support\Redactor;
use Omnipay\Paymos\Support\Signer;
use Symfony\Component\HttpFoundation\Request as HttpRequest;

/**
 * Paymos Merchant API v1 Gateway for Omnipay v3.
 *
 * Authentic custodial crypto payment gateway supporting:
 * - Hosted Checkout invoice creation via purchase() (POST /v1/invoices)
 * - Invoice status polling via fetchTransaction() (GET /v1/invoices/{invoiceId})
 * - Invoice cancellation via void() / cancelInvoice() (POST /v1/invoices/{invoiceId}/cancel)
 * - Server-calculated refunds via refund() (POST /v1/refunds)
 * - Constant-time webhook verification via acceptNotification() (X-Webhook-Signature)
 * - Unsigned server time lookup via fetchServerTime() (GET /v1/time)
 *
 * Production (pk_live_* and sk_live_*) and Sandbox (pk_test_* and sk_test_*) share the single
 * canonical API host https://api.paymos.io.
 */
class Gateway extends AbstractGateway
{
    private bool $hasCustomHttpClient = false;
    private ?int $defaultClientTimeout = null;

    public function __construct(?ClientInterface $httpClient = null, ?HttpRequest $httpRequest = null)
    {
        $this->hasCustomHttpClient = ($httpClient !== null);
        parent::__construct($httpClient, $httpRequest);
    }

    /**
     * @param array<string, mixed> $parameters
     * @return $this
     */
    public function initialize(array $parameters = [])
    {
        parent::initialize($parameters);
        if (!$this->hasCustomHttpClient) {
            $this->syncDefaultHttpClient($this->getTimeoutSeconds());
        }

        return $this;
    }

    public function getName(): string
    {
        return 'Paymos';
    }

    public function getShortName(): string
    {
        return 'Paymos';
    }

    /**
     * @return array<string, mixed>
     */
    public function getDefaultParameters(): array
    {
        return [
            'apiKey'                  => '',
            'apiSecret'               => '',
            'webhookSecret'           => '',
            'previousWebhookSecret'   => '',
            'projectId'               => '',
            'testMode'                => false,
            'baseUrl'                 => Catalog::API_BASE_URL,
            'allowLoopbackHttp'       => false,
            'webhookToleranceSeconds' => Catalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
            'timeoutSeconds'          => Catalog::DEFAULT_TIMEOUT_SECONDS,
        ];
    }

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

    public function getTestMode()
    {
        return $this->getParameter('testMode');
    }

    public function setTestMode($value)
    {
        return $this->setParameter('testMode', $value);
    }

    public function getBaseUrl(): string
    {
        return (string) $this->getParameter('baseUrl');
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
        $this->setParameter('timeoutSeconds', $value);
        if (
            !$this->hasCustomHttpClient
            && is_int($value)
            && $value >= Catalog::MIN_TIMEOUT_SECONDS
            && $value <= Catalog::MAX_TIMEOUT_SECONDS
        ) {
            $this->syncDefaultHttpClient($value);
        }

        return $this;
    }

    /**
     * Create a Paymos Hosted Checkout invoice (POST /v1/invoices).
     *
     * @param array<string, mixed> $options
     */
    public function purchase(array $options = []): PurchaseRequest
    {
        /** @var PurchaseRequest */
        return $this->createRequest(PurchaseRequest::class, $options);
    }

    /**
     * Fetch a Paymos invoice by invoice ID (GET /v1/invoices/{invoiceId}).
     *
     * @param array<string, mixed> $options
     */
    public function fetchTransaction(array $options = []): FetchTransactionRequest
    {
        /** @var FetchTransactionRequest */
        return $this->createRequest(FetchTransactionRequest::class, $options);
    }

    /**
     * Cancel an unpaid Paymos invoice (POST /v1/invoices/{invoiceId}/cancel).
     *
     * @param array<string, mixed> $options
     */
    public function void(array $options = []): CancelInvoiceRequest
    {
        /** @var CancelInvoiceRequest */
        return $this->createRequest(CancelInvoiceRequest::class, $options);
    }

    /**
     * Paymos-native alias for void() cancelling an unpaid invoice.
     *
     * @param array<string, mixed> $options
     */
    public function cancelInvoice(array $options = []): CancelInvoiceRequest
    {
        return $this->void($options);
    }

    /**
     * Create a server-calculated Paymos invoice refund (POST /v1/refunds).
     *
     * @param array<string, mixed> $options
     */
    public function refund(array $options = []): RefundRequest
    {
        $merged = array_replace($this->getParameters(), $options);
        if (!array_key_exists('currency', $options)) {
            unset($merged['currency']);
        }
        $client = $this->resolveHttpClientForTimeout($merged['timeoutSeconds'] ?? null);
        $request = new RefundRequest($client, $this->httpRequest);

        return $request->initialize($merged);
    }

    /**
     * Verify an incoming Paymos webhook delivery (X-Webhook-Signature).
     *
     * @param array<string, mixed> $options
     */
    public function acceptNotification(array $options = []): AcceptNotificationRequest
    {
        /** @var AcceptNotificationRequest */
        return $this->createRequest(AcceptNotificationRequest::class, $options);
    }

    /**
     * Fetch canonical Paymos server time via strictly unsigned GET /v1/time.
     *
     * @param array<string, mixed> $options
     */
    public function fetchServerTime(array $options = []): FetchServerTimeRequest
    {
        /** @var FetchServerTimeRequest */
        return $this->createRequest(FetchServerTimeRequest::class, $options);
    }

    /**
     * Create and initialize a request using either the caller-injected HTTP client or a default
     * client honoring the effective timeoutSeconds.
     *
     * @param string               $class
     * @param array<string, mixed> $parameters
     */
    protected function createRequest($class, array $parameters)
    {
        $merged = array_replace($this->getParameters(), $parameters);
        $client = $this->resolveHttpClientForTimeout($merged['timeoutSeconds'] ?? null);

        $obj = new $class($client, $this->httpRequest);

        return $obj->initialize($merged);
    }

    /**
     * Build a hardened default Omnipay HTTP client enforcing TLS verification and zero redirect following.
     */
    protected function getDefaultHttpClient(): ClientInterface
    {
        $rawTimeout = isset($this->parameters) ? $this->parameters->get('timeoutSeconds') : null;
        $timeout = $this->resolveValidTimeoutSeconds($rawTimeout);
        $this->defaultClientTimeout = $timeout;

        return $this->buildDefaultHttpClientForTimeout($timeout);
    }

    protected function buildDefaultHttpClientForTimeout(int $timeout): ClientInterface
    {
        if (
            class_exists(\Symfony\Component\HttpClient\HttpClient::class)
            && class_exists(\Symfony\Component\HttpClient\Psr18Client::class)
        ) {
            $symfonyClient = \Symfony\Component\HttpClient\HttpClient::create([
                'verify_peer'   => true,
                'verify_host'   => true,
                'max_redirects' => 0,
                'timeout'       => $timeout,
            ]);

            return new Client(new \Symfony\Component\HttpClient\Psr18Client($symfonyClient));
        }

        if (
            class_exists(\GuzzleHttp\Client::class)
            && is_subclass_of(\GuzzleHttp\Client::class, \Psr\Http\Client\ClientInterface::class)
        ) {
            return new Client(new \GuzzleHttp\Client([
                'verify'          => true,
                'allow_redirects' => false,
                'http_errors'     => false,
                'timeout'         => $timeout,
            ]));
        }

        return parent::getDefaultHttpClient();
    }

    private function resolveValidTimeoutSeconds(mixed $raw): int
    {
        if (
            is_int($raw)
            && $raw >= Catalog::MIN_TIMEOUT_SECONDS
            && $raw <= Catalog::MAX_TIMEOUT_SECONDS
        ) {
            return $raw;
        }

        return Catalog::DEFAULT_TIMEOUT_SECONDS;
    }

    private function syncDefaultHttpClient(mixed $rawTimeout): ClientInterface
    {
        if ($this->hasCustomHttpClient) {
            return $this->httpClient;
        }
        $timeout = $this->resolveValidTimeoutSeconds($rawTimeout);
        if ($this->defaultClientTimeout !== $timeout) {
            $this->httpClient = $this->buildDefaultHttpClientForTimeout($timeout);
            $this->defaultClientTimeout = $timeout;
        }

        return $this->httpClient;
    }

    private function resolveHttpClientForTimeout(mixed $rawTimeout): ClientInterface
    {
        if ($this->hasCustomHttpClient) {
            return $this->httpClient;
        }
        $timeout = $this->resolveValidTimeoutSeconds($rawTimeout);
        if ($this->defaultClientTimeout === $timeout) {
            return $this->httpClient;
        }

        return $this->buildDefaultHttpClientForTimeout($timeout);
    }

    /**
     * Sanitized debug representation preventing accidental credential exposure.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        $baseUrl = $this->getBaseUrl();
        try {
            $safeBaseUrl = Signer::validateApiBaseUrl($baseUrl, $this->getAllowLoopbackHttp());
        } catch (InvalidArgumentException) {
            $safeBaseUrl = Redactor::redactAndTruncate($baseUrl, 128);
        }

        $rawTestMode = $this->getTestMode();

        return [
            'name'                    => $this->getName(),
            'apiKey'                  => Redactor::maskKey($this->getApiKey()),
            'apiSecret'               => $this->getApiSecret() !== '' ? Redactor::REDACTED : '(not configured)',
            'webhookSecret'           => $this->getWebhookSecret() !== '' ? Redactor::REDACTED : '(not configured)',
            'previousWebhookSecret'   => $this->getPreviousWebhookSecret() !== '' ? Redactor::REDACTED : '(not configured)',
            'projectId'               => Redactor::redactAndTruncate($this->getProjectId(), 128),
            'testMode'                => is_bool($rawTestMode) ? $rawTestMode : ($rawTestMode === null ? false : '(invalid)'),
            'baseUrl'                 => $safeBaseUrl,
            'allowLoopbackHttp'       => $this->getAllowLoopbackHttp(),
            'webhookToleranceSeconds' => $this->getWebhookToleranceSeconds(),
            'timeoutSeconds'          => $this->getTimeoutSeconds(),
        ];
    }
}
