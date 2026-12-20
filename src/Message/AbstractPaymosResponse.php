<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

use Omnipay\Common\Message\AbstractResponse;
use Omnipay\Common\Message\RequestInterface;
use Omnipay\Paymos\Support\ProblemDetails;

/**
 * Base response for Paymos Merchant API v1 Omnipay v3 messages.
 */
abstract class AbstractPaymosResponse extends AbstractResponse
{
    protected int $httpStatus;
    protected ?ProblemDetails $problem;

    /**
     * @param array<string, mixed> $data
     */
    public function __construct(
        RequestInterface $request,
        array $data,
        int $httpStatus = 200,
        ?ProblemDetails $problem = null
    ) {
        parent::__construct($request, $data);
        $this->httpStatus = $httpStatus;
        $this->problem = $problem;
    }

    public function getStatusCode(): int
    {
        return $this->httpStatus;
    }

    public function getProblemDetails(): ?ProblemDetails
    {
        return $this->problem;
    }

    public function getCode(): ?string
    {
        if ($this->problem !== null) {
            return $this->problem->getCode();
        }

        return isset($this->data['status']) && is_string($this->data['status'])
            ? $this->data['status']
            : null;
    }

    public function getMessage(): ?string
    {
        if ($this->problem !== null) {
            return $this->problem->getDetail();
        }

        return null;
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'class'      => static::class,
            'httpStatus' => $this->httpStatus,
            'successful' => $this->isSuccessful(),
            'code'       => $this->getCode(),
            'problem'    => $this->problem?->__debugInfo(),
        ];
    }
}
