<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

use InvalidArgumentException;
use Omnipay\Common\Exception\InvalidRequestException;
use Omnipay\Paymos\Support\Catalog;
use Omnipay\Paymos\Support\Redactor;

/**
 * Create a server-calculated Paymos refund via signed POST /v1/refunds.
 *
 * Wire contract (contract.json):
 * - Authenticated with a Payment key (pk_live_* or pk_test_*; Payout rk_* keys are rejected)
 * - Accepts ONLY invoice_id, mode ('full' or 'overpayment'), and optional external_order_id
 * - Rejects forbidden fields: amount, currency, network, destination_address, address, parts
 *   (refund amount is server-calculated and sent back to first_sender)
 */
final class RefundRequest extends AbstractPaymosRequest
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

    public function getMode(): string
    {
        $val = $this->getParameter('mode');
        if ($val === null) {
            return 'full';
        }

        return is_string($val) ? $val : '';
    }

    public function setMode(string $value): self
    {
        return $this->setParameter('mode', $value);
    }

    public function getExternalOrderId(): ?string
    {
        $ext = $this->getParameter('externalOrderId');
        if (is_string($ext) && $ext !== '') {
            return $ext;
        }
        $txId = $this->getTransactionId();

        return is_string($txId) && $txId !== '' ? $txId : null;
    }

    public function setExternalOrderId(?string $value): self
    {
        return $this->setParameter('externalOrderId', $value);
    }

    public function setNetwork(mixed $value): self
    {
        return $this->setParameter('network', $value);
    }

    public function setDestinationAddress(mixed $value): self
    {
        return $this->setParameter('destination_address', $value);
    }

    public function setAddress(mixed $value): self
    {
        return $this->setParameter('address', $value);
    }

    public function setParts(mixed $value): self
    {
        return $this->setParameter('parts', $value);
    }

    /**
     * @return array<string, string>
     * @throws InvalidRequestException
     */
    public function getData(): array
    {
        // Reject forbidden refund override fields fail-closed per Paymos contract
        $forbiddenParamNames = array_merge(
            Catalog::REFUND_FORBIDDEN_FIELDS,
            ['destinationAddress']
        );
        foreach ($forbiddenParamNames as $forbidden) {
            $rawVal = $this->getParameter($forbidden);
            if ($rawVal !== null) {
                throw new InvalidRequestException(
                    "Paymos refunds do not accept '{$forbidden}'; refund amount and destination are server-calculated from first_sender."
                );
            }
        }

        $invoiceId = $this->getInvoiceId();
        if ($invoiceId === null || $invoiceId === '') {
            throw new InvalidRequestException('The transactionReference (or invoiceId) parameter is required.');
        }

        try {
            $cleanInvoiceId = Catalog::validateInvoiceId($invoiceId);
        } catch (InvalidArgumentException $e) {
            throw new InvalidRequestException(
                Redactor::redactAndTruncate($e->getMessage(), 240, $this->collectActiveSecrets()),
                0,
                null
            );
        }

        $mode = $this->getMode();
        if (!in_array($mode, Catalog::REFUND_MODES, true)) {
            throw new InvalidRequestException('Refund mode must be "full" or "overpayment".');
        }

        $payload = [
            'invoice_id' => $cleanInvoiceId,
            'mode'       => $mode,
        ];

        $externalOrderId = $this->getExternalOrderId();
        if ($externalOrderId !== null) {
            if (
                $externalOrderId !== trim($externalOrderId)
                || Redactor::hasOuterWhitespace($externalOrderId)
                || Redactor::containsControlChar($externalOrderId)
                || Redactor::containsFormatChar($externalOrderId)
                || Redactor::utf16Length($externalOrderId) > 128
            ) {
                throw new InvalidRequestException('external_order_id must be a control-free string up to 128 UTF-16 code units.');
            }
            if (Redactor::containsAnchoredSecretPrefix($externalOrderId)) {
                throw new InvalidRequestException('external_order_id must not contain Paymos credentials.');
            }
            $payload['external_order_id'] = $externalOrderId;
        }

        return $payload;
    }

    /**
     * @param array<string, string> $data
     */
    public function sendData($data): RefundResponse
    {
        $jsonBody = json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $result = $this->sendSignedApiRequest('POST', '/v1/refunds', '', $jsonBody);

        if ($result['problem'] !== null) {
            return new RefundResponse($this, $result['problem']->toArray(), $result['http_status'], $result['problem']);
        }

        return new RefundResponse($this, $result['body'] ?? [], $result['http_status']);
    }
}
