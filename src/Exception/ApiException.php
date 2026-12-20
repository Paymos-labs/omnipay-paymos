<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Exception;

use Omnipay\Paymos\Support\ProblemDetails;
use RuntimeException;
use Throwable;

/**
 * Sanitized Paymos Merchant API exception carrying an RFC 9457 ProblemDetails envelope.
 */
final class ApiException extends RuntimeException
{
    private ProblemDetails $problem;

    public function __construct(ProblemDetails $problem, ?Throwable $previous = null)
    {
        $this->problem = $problem;
        parent::__construct($problem->toSafeSummary(), $problem->getStatus(), $previous);
    }

    public function getHttpStatus(): int
    {
        return $this->problem->getStatus();
    }

    public function getErrorCode(): string
    {
        return $this->problem->getCode() ?? ProblemDetails::defaultCodeForStatus($this->problem->getStatus());
    }

    public function getProblemDetails(): ProblemDetails
    {
        return $this->problem;
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'status'  => $this->problem->getStatus(),
            'code'    => $this->getErrorCode(),
            'problem' => $this->problem->__debugInfo(),
        ];
    }
}
