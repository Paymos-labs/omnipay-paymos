<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

/**
 * Response for POST /v1/invoices/{invoiceId}/cancel.
 */
final class CancelInvoiceResponse extends AbstractPaymosResponse
{
    public function isSuccessful(): bool
    {
        if ($this->problem !== null || $this->httpStatus < 200 || $this->httpStatus >= 300) {
            return false;
        }
        $status = $this->getInvoiceStatus();

        return $status === null || $status === 'cancelled';
    }

    public function isCancelled(): bool
    {
        return $this->problem === null
            && $this->httpStatus >= 200
            && $this->httpStatus < 300
            && $this->getInvoiceStatus() === 'cancelled';
    }

    public function getInvoiceStatus(): ?string
    {
        return isset($this->data['status']) && is_string($this->data['status'])
            ? $this->data['status']
            : null;
    }

    public function getTransactionReference(): ?string
    {
        return isset($this->data['invoice_id']) && is_string($this->data['invoice_id'])
            ? $this->data['invoice_id']
            : null;
    }
}
