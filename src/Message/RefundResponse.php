<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

/**
 * Response for POST /v1/refunds.
 */
final class RefundResponse extends AbstractPaymosResponse
{
    public function isSuccessful(): bool
    {
        if ($this->problem !== null || ($this->httpStatus !== 200 && $this->httpStatus !== 201)) {
            return false;
        }
        $status = $this->getRefundStatus();

        return $status !== 'failed' && $status !== 'cancelled';
    }

    public function isPending(): bool
    {
        if ($this->problem !== null || ($this->httpStatus !== 200 && $this->httpStatus !== 201)) {
            return false;
        }

        return in_array($this->getRefundStatus(), ['created', 'pending_review', 'signed', 'cancelling'], true);
    }

    public function isCancelled(): bool
    {
        return $this->problem === null
            && ($this->httpStatus === 200 || $this->httpStatus === 201)
            && $this->getRefundStatus() === 'cancelled';
    }

    public function getTransactionReference(): ?string
    {
        return isset($this->data['withdrawal_id']) && is_string($this->data['withdrawal_id'])
            ? $this->data['withdrawal_id']
            : null;
    }

    public function getInvoiceId(): ?string
    {
        return isset($this->data['invoice_id']) && is_string($this->data['invoice_id'])
            ? $this->data['invoice_id']
            : null;
    }

    public function getRefundMode(): ?string
    {
        return isset($this->data['mode']) && is_string($this->data['mode'])
            ? $this->data['mode']
            : null;
    }

    public function getRefundStatus(): ?string
    {
        return isset($this->data['status']) && is_string($this->data['status'])
            ? $this->data['status']
            : null;
    }

    public function getAmount(): ?string
    {
        return isset($this->data['amount']) && is_string($this->data['amount'])
            ? $this->data['amount']
            : null;
    }

    public function getCurrency(): ?string
    {
        return isset($this->data['currency']) && is_string($this->data['currency'])
            ? $this->data['currency']
            : null;
    }

    public function getNetwork(): ?string
    {
        return isset($this->data['network']) && is_string($this->data['network'])
            ? $this->data['network']
            : null;
    }

    public function getFirstSender(): ?string
    {
        return isset($this->data['first_sender']) && is_string($this->data['first_sender'])
            ? $this->data['first_sender']
            : null;
    }
}
