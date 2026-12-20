<?php

declare(strict_types=1);

namespace Omnipay\Paymos\Message;

use InvalidArgumentException;
use Omnipay\Common\Exception\InvalidRequestException;
use Omnipay\Common\ItemInterface;
use Omnipay\Paymos\Support\Catalog;
use Omnipay\Paymos\Support\Redactor;

/**
 * Create a Paymos Hosted Checkout invoice via signed POST /v1/invoices.
 */
final class PurchaseRequest extends AbstractPaymosRequest
{
    /**
     * Preserve an explicit request currency if already set so Money/currency mismatches
     * fail closed in getData() regardless of parameter initialization order.
     */
    public function setMoney(\Money\Money $value): self
    {
        $existingCurrency = $this->getCurrency();
        if (!is_string($existingCurrency) || trim($existingCurrency) === '') {
            $this->setCurrency($value->getCurrency()->getCode());
        }

        return $this->setParameter('amount', $value);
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

    public function getNetwork(): ?string
    {
        $val = $this->getParameter('network');

        return is_string($val) && $val !== '' ? $val : null;
    }

    public function setNetwork(?string $value): self
    {
        return $this->setParameter('network', $value);
    }

    public function getCustomerFeePercent(): string|int|float|null
    {
        $val = $this->getParameter('customerFeePercent');

        return is_string($val) || is_int($val) || is_float($val) ? $val : null;
    }

    public function setCustomerFeePercent(string|int|float|null $value): self
    {
        return $this->setParameter('customerFeePercent', $value);
    }

    public function getClientId(): ?string
    {
        $val = $this->getParameter('clientId');

        return is_string($val) && $val !== '' ? $val : null;
    }

    public function setClientId(?string $value): self
    {
        return $this->setParameter('clientId', $value);
    }

    /**
     * @return list<array<string, mixed>>|null
     */
    public function getProducts(): ?array
    {
        $val = $this->getParameter('products');

        return is_array($val) ? $val : null;
    }

    /**
     * @param list<array<string, mixed>>|null $value
     */
    public function setProducts(?array $value): self
    {
        return $this->setParameter('products', $value);
    }

    /**
     * Build the strictly allowlisted POST /v1/invoices request body (zero secrets).
     *
     * @return array<string, mixed>
     * @throws InvalidRequestException
     */
    public function getData(): array
    {
        $rawAmount = $this->getParameter('amount');
        $rawCurrency = $this->getCurrency();

        if (!is_string($rawCurrency) || trim($rawCurrency) === '') {
            if ($rawAmount instanceof \Money\Money) {
                $rawCurrency = $rawAmount->getCurrency()->getCode();
            } else {
                throw new InvalidRequestException('The currency parameter is required.');
            }
        }

        $currency = strtoupper(trim($rawCurrency));
        $minorUnits = Catalog::currencyMinorUnits($currency);
        if ($minorUnits === null) {
            throw new InvalidRequestException(
                'Unsupported currency: must be one of the 45 ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.'
            );
        }

        if ($rawAmount === null || $rawAmount === '') {
            throw new InvalidRequestException('The amount parameter is required.');
        }

        $projectId = $this->getProjectId();
        if ($projectId === '') {
            throw new InvalidRequestException('The projectId parameter is required.');
        }

        try {
            $cleanProjectId = Catalog::validateProjectId($projectId);
        } catch (InvalidArgumentException $e) {
            throw new InvalidRequestException(
                Redactor::redactAndTruncate($e->getMessage(), 240, $this->collectActiveSecrets()),
                0,
                null
            );
        }

        if ($rawAmount instanceof \Money\Money) {
            $moneyCurrency = strtoupper(trim($rawAmount->getCurrency()->getCode()));
            if ($moneyCurrency !== $currency) {
                throw new InvalidRequestException('Money currency does not match the request currency.');
            }
            $formattedAmount = self::formatMinorUnitsDigits($rawAmount->getAmount(), $minorUnits);
        } elseif (is_int($rawAmount)) {
            if ($rawAmount <= 0) {
                throw new InvalidRequestException('Amount must be strictly positive.');
            }
            if ($minorUnits === 0) {
                $formattedAmount = (string) $rawAmount;
            } else {
                $divisor = 10 ** $minorUnits;
                $major = intdiv($rawAmount, $divisor);
                $minor = $rawAmount % $divisor;
                $formattedAmount = $major . '.' . str_pad((string) $minor, $minorUnits, '0', STR_PAD_LEFT);
            }
        } else {
            try {
                $formattedAmount = Catalog::formatAmountForCurrency($rawAmount, $currency);
            } catch (InvalidArgumentException $e) {
                throw new InvalidRequestException(
                    Redactor::redactAndTruncate($e->getMessage(), 240, $this->collectActiveSecrets()),
                    0,
                    null
                );
            }
        }

        $payload = [
            'project_id' => $cleanProjectId,
            'amount'     => $formattedAmount,
            'currency'   => $currency,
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

        $network = $this->getNetwork();
        if ($network !== null) {
            $upperNet = strtoupper(trim($network));
            if (!Catalog::isDepositNetwork($upperNet)) {
                throw new InvalidRequestException('network must be one of Paymos\'s 13 supported mainnet deposit networks.');
            }
            $payload['network'] = $upperNet;
        }

        $rawFeePercent = $this->getParameter('customerFeePercent');
        if ($rawFeePercent !== null) {
            $payload['customer_fee_percent'] = self::validateCustomerFeePercent($rawFeePercent);
        }

        $clientId = $this->getClientId();
        if ($clientId !== null) {
            if (
                $clientId !== trim($clientId)
                || Redactor::hasOuterWhitespace($clientId)
                || Redactor::containsControlChar($clientId)
                || Redactor::containsFormatChar($clientId)
                || Redactor::utf16Length($clientId) > 128
            ) {
                throw new InvalidRequestException('client_id must be a control-free string up to 128 UTF-16 code units.');
            }
            if (Redactor::containsAnchoredSecretPrefix($clientId)) {
                throw new InvalidRequestException('client_id must not contain Paymos credentials.');
            }
            $payload['client_id'] = $clientId;
        }

        $products = $this->resolveProducts($currency);
        if ($products !== null) {
            $payload['products'] = $products;
        }

        return $payload;
    }

    /**
     * @param array<string, mixed> $data
     */
    public function sendData($data): PurchaseResponse
    {
        $jsonBody = json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $result = $this->sendSignedApiRequest('POST', '/v1/invoices', '', $jsonBody);

        if ($result['problem'] !== null) {
            return new PurchaseResponse($this, $result['problem']->toArray(), $result['http_status'], $result['problem']);
        }

        return new PurchaseResponse($this, $result['body'] ?? [], $result['http_status']);
    }

    /**
     * Resolve line items from explicit `products` parameter or Omnipay `items` bag.
     *
     * @return list<array<string, mixed>>|null
     * @throws InvalidRequestException
     */
    private function resolveProducts(string $currency): ?array
    {
        $explicit = $this->getProducts();
        if ($explicit !== null) {
            return $this->validateProductsList($explicit, $currency);
        }

        $items = $this->getItems();
        if ($items === null || count($items) === 0) {
            return null;
        }

        $converted = [];
        /** @var ItemInterface $item */
        foreach ($items as $item) {
            $entry = [
                'title'       => (string) $item->getName(),
                'quantity'    => (int) $item->getQuantity(),
                'unit_amount' => $item->getPrice(),
            ];
            $desc = $item->getDescription();
            if (is_string($desc) && $desc !== '') {
                $entry['description'] = $desc;
            }
            $converted[] = $entry;
        }

        return $this->validateProductsList($converted, $currency);
    }

    /**
     * @param array<int|string, mixed> $items
     * @return list<array<string, mixed>>
     * @throws InvalidRequestException
     */
    private function validateProductsList(array $items, string $currency): array
    {
        if (!array_is_list($items) || count($items) < 1 || count($items) > 50) {
            throw new InvalidRequestException('products must be a list containing between 1 and 50 line items.');
        }

        $allowedKeys = ['title' => true, 'quantity' => true, 'unit_amount' => true, 'description' => true];
        $normalized = [];

        foreach ($items as $item) {
            if (!is_array($item)) {
                throw new InvalidRequestException('Each product line item must be an associative array.');
            }
            foreach (array_keys($item) as $key) {
                if (!is_string($key) || !isset($allowedKeys[$key])) {
                    throw new InvalidRequestException('Product line item contains an unsupported field.');
                }
            }

            $title = $item['title'] ?? null;
            if (!is_string($title) || trim($title) === '' || Redactor::containsControlChar($title)) {
                throw new InvalidRequestException('Each product line item requires a non-empty control-free title.');
            }

            $quantity = $item['quantity'] ?? null;
            if (!is_int($quantity) || $quantity < 1) {
                throw new InvalidRequestException('Each product line item requires a positive integer quantity.');
            }

            if (!array_key_exists('unit_amount', $item)) {
                throw new InvalidRequestException('Each product line item requires unit_amount.');
            }
            try {
                $unitAmount = Catalog::formatAmountForCurrency($item['unit_amount'], $currency);
            } catch (InvalidArgumentException $e) {
                throw new InvalidRequestException(
                    'Invalid product unit_amount: ' . Redactor::redactAndTruncate($e->getMessage(), 200, $this->collectActiveSecrets()),
                    0,
                    null
                );
            }

            $entry = [
                'title' => $title,
            ];

            if (array_key_exists('description', $item) && $item['description'] !== null) {
                if (!is_string($item['description']) || Redactor::containsControlChar($item['description'])) {
                    throw new InvalidRequestException('Product description must be a control-free string.');
                }
                if ($item['description'] !== '') {
                    $entry['description'] = $item['description'];
                }
            }

            $entry['quantity'] = $quantity;
            $entry['unit_amount'] = $unitAmount;

            $normalized[] = $entry;
        }

        return $normalized;
    }

    /**
     * Format a strictly positive canonical minor-unit digit string to exact major-unit decimal
     * precision using pure string math (zero floating-point rounding).
     *
     * @throws InvalidRequestException
     */
    private static function formatMinorUnitsDigits(string $minorDigits, int $minorUnits): string
    {
        if (preg_match('/\A[1-9][0-9]*\z/', $minorDigits) !== 1) {
            throw new InvalidRequestException('Amount must be strictly positive.');
        }

        if ($minorUnits === 0) {
            $formatted = $minorDigits;
        } elseif (strlen($minorDigits) <= $minorUnits) {
            $formatted = '0.' . str_pad($minorDigits, $minorUnits, '0', STR_PAD_LEFT);
        } else {
            $formatted = substr($minorDigits, 0, -$minorUnits) . '.' . substr($minorDigits, -$minorUnits);
        }

        if (!Catalog::isValidPositiveDecimal($formatted)) {
            throw new InvalidRequestException('Amount exceeds maximum supported precision.');
        }

        return $formatted;
    }

    /**
     * Strictly validate customer_fee_percent as an untrimmed-rejected canonical decimal in [0, 100]
     * using exact string/integer math (rejecting IEEE-754 boundary rounding like 100.000000000000001).
     *
     * @throws InvalidRequestException
     */
    private static function validateCustomerFeePercent(mixed $rawFeePercent): string
    {
        if (is_bool($rawFeePercent)) {
            throw new InvalidRequestException('customer_fee_percent must be a canonical decimal between 0 and 100.');
        }

        if (is_string($rawFeePercent)) {
            if (
                $rawFeePercent === ''
                || $rawFeePercent !== trim($rawFeePercent)
                || Redactor::hasOuterWhitespace($rawFeePercent)
                || Redactor::containsControlChar($rawFeePercent)
                || Redactor::containsFormatChar($rawFeePercent)
            ) {
                throw new InvalidRequestException('customer_fee_percent must be a canonical decimal between 0 and 100.');
            }
            $feeStr = $rawFeePercent;
        } elseif (is_int($rawFeePercent)) {
            if ($rawFeePercent < 0 || $rawFeePercent > 100) {
                throw new InvalidRequestException('customer_fee_percent must be a canonical decimal between 0 and 100.');
            }
            $feeStr = (string) $rawFeePercent;
        } elseif (is_float($rawFeePercent)) {
            if (!is_finite($rawFeePercent) || $rawFeePercent < 0.0 || $rawFeePercent > 100.0) {
                throw new InvalidRequestException('customer_fee_percent must be a canonical decimal between 0 and 100.');
            }
            $feeStr = rtrim(rtrim(sprintf('%.12F', $rawFeePercent), '0'), '.');
            if ($feeStr === '' || $feeStr === '-0') {
                $feeStr = '0';
            }
        } else {
            throw new InvalidRequestException('customer_fee_percent must be a canonical decimal between 0 and 100.');
        }

        if (!Catalog::isValidNonNegativeDecimal($feeStr) || !self::isDecimalAtMostHundred($feeStr)) {
            throw new InvalidRequestException('customer_fee_percent must be a canonical decimal between 0 and 100.');
        }

        return $feeStr;
    }

    private static function isDecimalAtMostHundred(string $decimal): bool
    {
        if (str_contains($decimal, '.')) {
            [$intPart, $fracPart] = explode('.', $decimal, 2);
        } else {
            $intPart = $decimal;
            $fracPart = '';
        }

        if (strlen($intPart) > 3) {
            return false;
        }
        $intVal = (int) $intPart;
        if ($intVal < 100) {
            return true;
        }
        if ($intVal > 100) {
            return false;
        }

        return trim($fracPart, '0') === '';
    }
}
