<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

use InvalidArgumentException;
use Omnipay\Common\Exception\InvalidRequestException;
use Omnipay\Paymos\Support\Catalog;
use Omnipay\Paymos\Support\Redactor;

/**
 * Cancel an unpaid Paymos invoice via signed POST /v1/invoices/{invoiceId}/cancel with JSON reason body.
 */
final class CancelInvoiceRequest extends AbstractPaymosRequest
{
    public const DEFAULT_CANCEL_REASON = 'Cancelled by merchant';
    public const MAX_REASON_LENGTH = 500;

    public function getInvoiceId(): ?string
    {
        $val = $this->getParameter('invoiceId');
        if (is_string($val) && $val !== '') {
            return $val;
        }
        $ref = $this->getTransactionReference();

        return is_string($ref) && $ref !== '' ? $ref : null;
    }

    public function setInvoiceId(?string $value): self
    {
        return $this->setParameter('invoiceId', $value);
    }

    public function getReason(): ?string
    {
        $val = $this->getParameter('reason');

        return is_string($val) ? $val : null;
    }

    public function setReason(mixed $value): self
    {
        return $this->setParameter('reason', $value);
    }

    /**
     * @return array{invoice_id:string, reason:string}
     * @throws InvalidRequestException
     */
    public function getData(): array
    {
        $invoiceId = $this->getInvoiceId();
        if ($invoiceId === null || $invoiceId === '') {
            throw new InvalidRequestException('The transactionReference (or invoiceId) parameter is required.');
        }

        try {
            $cleanId = Catalog::validateInvoiceId($invoiceId);
        } catch (InvalidArgumentException $e) {
            throw new InvalidRequestException(
                Redactor::redactAndTruncate($e->getMessage(), 240, $this->collectActiveSecrets()),
                0,
                null
            );
        }

        return [
            'invoice_id' => $cleanId,
            'reason'     => $this->resolveCancelReason(),
        ];
    }

    /**
     * Sends POST /v1/invoices/{invoiceId}/cancel with JSON body {"reason": ...}.
     *
     * @param array{invoice_id:string, reason?:string} $data
     */
    public function sendData($data): CancelInvoiceResponse
    {
        $reason = isset($data['reason']) && is_string($data['reason']) && trim($data['reason']) !== ''
            ? trim($data['reason'])
            : self::DEFAULT_CANCEL_REASON;
        $jsonBody = json_encode(
            ['reason' => $reason],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );
        $path = '/v1/invoices/' . $data['invoice_id'] . '/cancel';
        $result = $this->sendSignedApiRequest('POST', $path, '', $jsonBody);

        if ($result['problem'] !== null) {
            return new CancelInvoiceResponse($this, $result['problem']->toArray(), $result['http_status'], $result['problem']);
        }

        return new CancelInvoiceResponse($this, $result['body'] ?? [], $result['http_status']);
    }

    /**
     * Validate cancellation reason (1..500 characters, control-free, no Paymos credentials).
     * Defaults to DEFAULT_CANCEL_REASON when omitted (null) so standard Omnipay void() stays ergonomic.
     *
     * @throws InvalidRequestException
     */
    private function resolveCancelReason(): string
    {
        $rawReason = $this->getParameter('reason');
        if ($rawReason === null) {
            return self::DEFAULT_CANCEL_REASON;
        }
        if (
            !is_string($rawReason)
            || Redactor::containsControlChar($rawReason)
            || Redactor::containsFormatChar($rawReason)
        ) {
            throw new InvalidRequestException(
                'reason must be a non-empty control-free string (1 to ' . self::MAX_REASON_LENGTH . ' characters).'
            );
        }

        $cleanReason = trim($rawReason);
        if ($cleanReason === '' || Redactor::utf8Length($cleanReason) > self::MAX_REASON_LENGTH) {
            throw new InvalidRequestException(
                'reason must be a non-empty control-free string (1 to ' . self::MAX_REASON_LENGTH . ' characters).'
            );
        }
        if (Redactor::containsAnchoredSecretPrefix($cleanReason)) {
            throw new InvalidRequestException('reason must not contain Paymos credentials.');
        }

        return $cleanReason;
    }
}
