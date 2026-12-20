<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

use InvalidArgumentException;
use Omnipay\Common\Message\RedirectResponseInterface;
use Omnipay\Common\Message\RequestInterface;
use Omnipay\Paymos\Exception\ApiException;
use Omnipay\Paymos\Support\Catalog;
use Omnipay\Paymos\Support\ProblemDetails;

/**
 * Hosted Checkout redirect response for POST /v1/invoices.
 *
 * Because Paymos Hosted Checkout is asynchronous:
 * - isSuccessful() is ALWAYS false
 * - isRedirect() is true when a strictly allowlisted payment_url is returned
 * - getRedirectMethod() is strictly 'GET'
 * - getRedirectUrl() is strictly allowlisted to https://checkout.paymos.io/invoice/{id}
 *   or https://pay.paymos.io/i/{id}
 */
final class PurchaseResponse extends AbstractPaymosResponse implements RedirectResponseInterface
{
    private ?string $validatedRedirectUrl = null;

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
            $rawUrl = $this->data['payment_url'] ?? null;
            if (!is_string($rawUrl) || $rawUrl === '') {
                throw new ApiException(
                    ProblemDetails::create(
                        502,
                        'invalid_redirect_url',
                        'Paymos invoice response did not contain a Hosted Checkout payment_url.',
                        'Bad Gateway'
                    )
                );
            }
            try {
                $this->validatedRedirectUrl = Catalog::validateHostedCheckoutUrl($rawUrl);
            } catch (InvalidArgumentException) {
                throw new ApiException(
                    ProblemDetails::create(
                        502,
                        'invalid_redirect_url',
                        'Paymos invoice response contained an untrusted Hosted Checkout URL.',
                        'Bad Gateway'
                    )
                );
            }
        }
    }

    /**
     * Hosted Checkout requires async customer payment; purchase() never settles synchronously.
     */
    public function isSuccessful(): bool
    {
        return false;
    }

    public function isRedirect(): bool
    {
        return $this->problem === null && $this->validatedRedirectUrl !== null;
    }

    public function isPending(): bool
    {
        return $this->problem === null
            && Catalog::invoiceStatusCategory($this->getInvoiceStatus()) === 'open';
    }

    public function getRedirectUrl(): ?string
    {
        return $this->validatedRedirectUrl;
    }

    public function getRedirectMethod(): string
    {
        return 'GET';
    }

    /**
     * @return array<string, mixed>
     */
    public function getRedirectData(): array
    {
        return [];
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

    public function getInvoiceStatus(): ?string
    {
        return isset($this->data['status']) && is_string($this->data['status'])
            ? $this->data['status']
            : null;
    }
}
