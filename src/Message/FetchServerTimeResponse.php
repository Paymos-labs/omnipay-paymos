<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

use Omnipay\Common\Message\RequestInterface;
use Omnipay\Paymos\Exception\ApiException;
use Omnipay\Paymos\Support\Catalog;
use Omnipay\Paymos\Support\ProblemDetails;

/**
 * Response for unsigned GET /v1/time -> {"server_time": <unix_int>}.
 */
final class FetchServerTimeResponse extends AbstractPaymosResponse
{
    private ?int $serverTime = null;

    /**
     * @param array<string, mixed> $data
     * @throws ApiException
     */
    public function __construct(
        RequestInterface $request,
        array $data,
        int $httpStatus = 200,
        ?ProblemDetails $problem = null
    ) {
        parent::__construct($request, $data, $httpStatus, $problem);

        if ($this->problem === null && $this->httpStatus >= 200 && $this->httpStatus < 300) {
            $raw = $this->data['server_time'] ?? null;
            if (!is_int($raw) || $raw <= 0 || $raw > Catalog::MAX_UNIX_TIMESTAMP) {
                throw new ApiException(
                    ProblemDetails::create(
                        502,
                        'invalid_upstream_payload',
                        'Paymos /v1/time response did not contain a valid positive integer server_time.',
                        'Bad Gateway'
                    )
                );
            }
            $this->serverTime = $raw;
        }
    }

    public function isSuccessful(): bool
    {
        return $this->problem === null && $this->serverTime !== null;
    }

    public function getServerTime(): ?int
    {
        return $this->serverTime;
    }

    public function getTimestamp(): ?int
    {
        return $this->serverTime;
    }
}
