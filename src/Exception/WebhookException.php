<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Exception;

use Omnipay\Paymos\Support\ProblemDetails;
use RuntimeException;
use Throwable;

/**
 * Fail-closed Paymos webhook exception carrying a fixed non-oracle RFC 9457 ProblemDetails.
 */
final class WebhookException extends RuntimeException
{
    private ProblemDetails $problem;
    private string $reason;

    public function __construct(
        ProblemDetails $problem,
        string $reason = 'invalid_signature',
        ?Throwable $previous = null
    ) {
        $this->problem = $problem;
        $this->reason = $reason;
        parent::__construct($problem->toSafeSummary(), $problem->getStatus(), $previous);
    }

    public function getHttpStatus(): int
    {
        return $this->problem->getStatus();
    }

    public function getReason(): string
    {
        return $this->reason;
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
            'reason'  => $this->reason,
            'problem' => $this->problem->__debugInfo(),
        ];
    }
}
