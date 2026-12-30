<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

use Omnipay\Paymos\Support\Catalog;

/**
 * Response for GET /v1/invoices/{invoiceId} mapping all 9 canonical wire InvoiceStatus values:
 * - isSuccessful() === true ONLY on 'paid' or 'paid_over'
 * - isPending()    === true on 'awaiting_client', 'awaiting_payment', 'confirming', 'underpaid_waiting'
 * - isCancelled()  === true on 'cancelled' or 'expired'
 * - isUnderpaid()  === true on 'underpaid'
 */
final class FetchTransactionResponse extends AbstractPaymosResponse
{
    public function getInvoiceStatus(): ?string
    {
        if ($this->problem !== null) {
            return null;
        }
        $status = $this->data['status'] ?? null;

        return is_string($status) && Catalog::isInvoiceStatus($status) ? $status : null;
    }

    public function isTest(): ?bool
    {
        if ($this->problem !== null) {
            return null;
        }

        return array_key_exists('is_test', $this->data) && is_bool($this->data['is_test'])
            ? $this->data['is_test']
            : null;
    }

    public function isSuccessful(): bool
    {
        if ($this->problem !== null || $this->httpStatus < 200 || $this->httpStatus >= 300) {
            return false;
        }
        if (!$this->hasMatchingEnvironment()) {
            return false;
        }

        return in_array($this->getInvoiceStatus(), Catalog::SETTLED_INVOICE_STATUSES, true);
    }

    private function hasMatchingEnvironment(): bool
    {
        $isTest = $this->isTest();
        if ($isTest === null) {
            return false;
        }

        $request = $this->getRequest();
        if ($request instanceof AbstractPaymosRequest) {
            try {
                $expectedTestMode = $request->requireStrictTestMode();
            } catch (\Throwable) {
                return false;
            }
            if (!$request->hasConsistentCredentialEnvironment($expectedTestMode)) {
                return false;
            }
        } elseif (method_exists($request, 'getTestMode')) {
            $rawTestMode = $request->getTestMode();
            if ($rawTestMode === null) {
                $expectedTestMode = false;
            } elseif (is_bool($rawTestMode)) {
                $expectedTestMode = $rawTestMode;
            } else {
                return false;
            }
        } else {
            return false;
        }

        if ($isTest !== $expectedTestMode) {
            return false;
        }

        if (method_exists($request, 'getProjectId')) {
            $configuredProjectId = trim((string) $request->getProjectId());
            if ($configuredProjectId !== '') {
                $invoiceProjectId = $this->data['project_id'] ?? null;
                if (!is_string($invoiceProjectId) || $invoiceProjectId !== $configuredProjectId) {
                    return false;
                }
            }
        }

        return true;
    }

    public function isPending(): bool
    {
        if ($this->problem !== null || $this->httpStatus < 200 || $this->httpStatus >= 300) {
            return false;
        }
        if (!$this->hasMatchingEnvironment()) {
            return false;
        }

        return in_array($this->getInvoiceStatus(), Catalog::OPEN_INVOICE_STATUSES, true);
    }

    public function isCancelled(): bool
    {
        if ($this->problem !== null || $this->httpStatus < 200 || $this->httpStatus >= 300) {
            return false;
        }
        if (!$this->hasMatchingEnvironment()) {
            return false;
        }

        return in_array($this->getInvoiceStatus(), ['cancelled', 'expired'], true);
    }

    public function isUnderpaid(): bool
    {
        if ($this->problem !== null || $this->httpStatus < 200 || $this->httpStatus >= 300) {
            return false;
        }
        if (!$this->hasMatchingEnvironment()) {
            return false;
        }

        return $this->getInvoiceStatus() === 'underpaid';
    }

    public function isExpired(): bool
    {
        if ($this->problem !== null || $this->httpStatus < 200 || $this->httpStatus >= 300) {
            return false;
        }
        if (!$this->hasMatchingEnvironment()) {
            return false;
        }

        return $this->getInvoiceStatus() === 'expired';
    }

    public function isTerminal(): bool
    {
        if ($this->problem !== null || $this->httpStatus < 200 || $this->httpStatus >= 300) {
            return false;
        }
        if (!$this->hasMatchingEnvironment()) {
            return false;
        }

        return Catalog::isTerminalInvoiceStatus($this->getInvoiceStatus());
    }

    public function getTransactionReference(): ?string
    {
        return isset($this->data['invoice_id']) && is_string($this->data['invoice_id'])
            ? $this->data['invoice_id']
            : null;
    }

    public function getTransactionId(): ?string
    {
        if (
            isset($this->data['order'])
            && is_array($this->data['order'])
            && isset($this->data['order']['external_id'])
            && is_string($this->data['order']['external_id'])
        ) {
            return $this->data['order']['external_id'];
        }

        return null;
    }

    public function getPaymentUrl(): ?string
    {
        $raw = $this->data['payment_url'] ?? null;

        return is_string($raw) && Catalog::isValidHostedCheckoutUrl($raw) ? $raw : null;
    }
}
