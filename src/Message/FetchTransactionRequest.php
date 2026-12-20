<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

use InvalidArgumentException;
use Omnipay\Common\Exception\InvalidRequestException;
use Omnipay\Paymos\Support\Catalog;
use Omnipay\Paymos\Support\Redactor;

/**
 * Fetch a Paymos invoice by ID via signed GET /v1/invoices/{invoiceId}.
 */
final class FetchTransactionRequest extends AbstractPaymosRequest
{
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

    /**
     * @return array{invoice_id:string}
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

        return ['invoice_id' => $cleanId];
    }

    /**
     * @param array{invoice_id:string} $data
     */
    public function sendData($data): FetchTransactionResponse
    {
        $path = '/v1/invoices/' . $data['invoice_id'];
        $result = $this->sendSignedApiRequest('GET', $path, '', null);

        if ($result['problem'] !== null) {
            return new FetchTransactionResponse($this, $result['problem']->toArray(), $result['http_status'], $result['problem']);
        }

        return new FetchTransactionResponse($this, $result['body'] ?? [], $result['http_status']);
    }
}
