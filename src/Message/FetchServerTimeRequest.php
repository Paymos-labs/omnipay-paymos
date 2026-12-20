<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

/**
 * Fetch canonical Paymos server time via strictly UNSIGNED GET /v1/time.
 *
 * NEVER sends Authorization or X-Request-Timestamp headers, even when credentials
 * are configured on the gateway.
 */
final class FetchServerTimeRequest extends AbstractPaymosRequest
{
    /**
     * @return array<string, mixed>
     */
    public function getData(): array
    {
        return [];
    }

    /**
     * @param array<string, mixed> $data
     */
    public function sendData($data): FetchServerTimeResponse
    {
        $result = $this->sendUnsignedApiRequest('GET', '/v1/time');

        if ($result['problem'] !== null) {
            return new FetchServerTimeResponse($this, $result['problem']->toArray(), $result['http_status'], $result['problem']);
        }

        return new FetchServerTimeResponse($this, $result['body'] ?? [], $result['http_status']);
    }
}
